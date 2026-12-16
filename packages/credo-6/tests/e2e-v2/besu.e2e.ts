// The native bindings register themselves into the CommonJS *-shared packages, so they must load before Credo does.
import { anoncreds } from '@hyperledger/anoncreds-nodejs'
import { Store, askar } from '@openwallet-foundation/askar-nodejs'

import type {
  AnonCredsDidCommProofFormat,
  AnonCredsHolderService,
  AnonCredsProof,
  AnonCredsProofRequest,
  CreateProofOptions,
} from '@credo-ts/anoncreds'
import type { AgentContext } from '@credo-ts/core'
import type {
  DidCommProofExchangeRecord,
  DidCommProofFormatAcceptRequestOptions,
  DidCommProofFormatCreateReturn,
  DidCommProofFormatProcessOptions,
} from '@credo-ts/didcomm'
import type { KanonCircuitInput, KanonProof, KanonProver, NonRevocationProofEntry } from '@ajna-inc/kanon-sdk/v2'

import { randomBytes } from 'node:crypto'
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { dirname, join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { fileURLToPath } from 'node:url'

import {
  KanonRevocationIssuer,
  KanonV2Client,
  NOW,
  SnarkjsKanonProver,
  buildOrgDid,
  createNonRevocationPresentation,
  decodeNonRevocationWire,
  loadKanonPoseidon,
  nodeFileLoader,
  pinnedCircuit,
  splitLinkSecret,
  syncCredential,
  terminateSnarkjs,
  uuidV4,
} from '@ajna-inc/kanon-sdk/v2'
import {
  AnonCredsDidCommCredentialFormatService,
  AnonCredsDidCommProofFormatService,
  AnonCredsHolderServiceSymbol,
  AnonCredsLinkSecretRepository,
  AnonCredsModule,
} from '@credo-ts/anoncreds'
import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, DidsModule, JsonEncoder } from '@credo-ts/core'
import {
  DidCommAttachment,
  DidCommAttachmentData,
  DidCommAutoAcceptCredential,
  DidCommAutoAcceptProof,
  DidCommCredentialState,
  DidCommCredentialV2Protocol,
  DidCommHttpOutboundTransport,
  DidCommModule,
  DidCommProofState,
  DidCommProofV2Protocol,
} from '@credo-ts/didcomm'
import { DidCommHttpInboundTransport, agentDependencies } from '@credo-ts/node'
import { Contract, HDNodeWallet, Interface, JsonRpcProvider, Network, Wallet, id } from 'ethers'

import {
  STATUS,
  type GovernanceCall,
  type VdrGovernance,
  approveDidCalls,
  registerGovernedSchemaCall,
  registerOrgCall,
  setGrantCall,
  setOrgStatusCall,
  vdrGovernance,
} from '../../../../../sdk/test/v2/governance'
import {
  KanonAnonCredsProofFormatService,
  KanonAnonCredsRegistry,
  KanonClientService,
  KanonDidResolver,
  KanonModule,
  OriginalAnonCredsHolderServiceSymbol,
  type KanonProofVerifier,
  type KanonSelectedCredentials,
  toSnarkjsProof,
} from '../../src'
import { findRevocationRecord } from '../../src/revocation/records'
import { snarkjsGroth16 } from '../helpers'

const HERE = dirname(fileURLToPath(import.meta.url))
const KANON = join(HERE, '..', '..', '..', '..', '..')
const ARTIFACTS = join(KANON, 'contracts', 'artifacts', 'contracts', 'v2')
const CIRCUIT_DIR = join(KANON, 'contracts', 'build', 'circom', 'v2')
const MNEMONIC = 'test test test test test test test test test test test junk'
const PIN_PROXY = 'http://127.0.0.1:8663'
const LAG_PROXY = 'http://127.0.0.1:8662'

interface AcapyAgentEnv {
  admin: string
  inbound: number
  adminPort: number
  orgUuid?: string
  address?: string
}

interface E2eEnv {
  rpc: string
  deployment: string
  webhookPort: number
  agents: Record<'school-a' | 'school-b' | 'school-c' | 'verifier' | 'verifier-lag', AcapyAgentEnv>
}

interface Deployment {
  chainId: string
  resolverRegistry: string
  kanon: { membership: string; timelock: string; governor: string }
  vdrs: Record<string, Record<string, string>>
}

type Status = 'pass' | 'fail' | 'not run' | 'info'

interface ScenarioResult {
  id: string
  title: string
  status: Status
  detail: string[]
  ms: number
}

class NotRun extends Error {}

const ENV = process.env.KANON_E2E_ENV
const env = ENV === undefined ? undefined : (JSON.parse(readFileSync(ENV, 'utf8')) as E2eEnv)

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function until<T>(what: string, fn: () => Promise<T | undefined>, timeoutMs = 60_000, everyMs = 500): Promise<T> {
  const end = Date.now() + timeoutMs
  for (;;) {
    const v = await fn()
    if (v !== undefined) return v
    if (Date.now() > end) throw new Error(`timed out after ${timeoutMs} ms waiting for ${what}`)
    await sleep(everyMs)
  }
}

function abiOf(file: string, name: string): Interface {
  return new Interface((JSON.parse(readFileSync(join(ARTIFACTS, file, `${name}.sol`, `${name}.json`), 'utf8')) as { abi: never[] }).abi)
}

function dirSize(path: string): number {
  const s = statSync(path)
  if (!s.isDirectory()) return s.size
  return readdirSync(path).reduce((n, f) => n + dirSize(join(path, f)), 0)
}

class TimedProver implements KanonProver {
  public readonly times: number[] = []
  public constructor(private readonly inner: KanonProver) {}
  public async prove(input: KanonCircuitInput): Promise<KanonProof> {
    const t = performance.now()
    try {
      return await this.inner.prove(input)
    } finally {
      this.times.push(performance.now() - t)
    }
  }
}

class CapturingLogger extends ConsoleLogger {
  public readonly warnings: string[] = []
  public readonly errors: string[] = []
  public constructor() {
    super()
  }
  public override warn(message: string): void {
    this.warnings.push(message)
  }
  public override error(message: string, data?: Record<string, unknown>): void {
    this.errors.push(`${message}${data === undefined ? '' : ` ${JSON.stringify(data, (_k, v: unknown) => (v instanceof Error ? v.message : v))}`}`)
  }
}

type ProofFormat = KanonAnonCredsProofFormatService | AnonCredsDidCommProofFormatService
type BorrowFn = (proofRequest: AnonCredsProofRequest) => Promise<string>

const proofVerifier: KanonProofVerifier = async ({ vkey, publicSignals, proof }) =>
  snarkjsGroth16().verify(JSON.parse(vkey), [...publicSignals], toSnarkjsProof(proof))

function makeAgent(name: string, port: number, rpcUrl: string, proofFormat: ProofFormat, logger: CapturingLogger, prover?: KanonProver) {
  return new Agent({
    config: { logger, allowInsecureHttpUrls: true },
    dependencies: agentDependencies,
    modules: {
      askar: new AskarModule({
        askar,
        store: { id: `${name}-${uuidV4()}`, key: Store.generateRawKey(), keyDerivationMethod: 'raw', database: { type: 'sqlite', config: { inMemory: true } } },
      }),
      anoncreds: new AnonCredsModule({ anoncreds, registries: [new KanonAnonCredsRegistry()] }),
      dids: new DidsModule({ resolvers: [new KanonDidResolver()] }),
      kanon: new KanonModule({
        chainId: Number(deployment().chainId),
        rpcUrls: [rpcUrl],
        resolverRegistryAddress: deployment().resolverRegistry,
        vdr: vdrName(),
        revocation: prover === undefined ? { syncIntervalMs: 0 } : { prover, proofVerifier, syncIntervalMs: 0 },
      }),
      didcomm: new DidCommModule({
        endpoints: [`http://127.0.0.1:${port}`],
        transports: { inbound: [new DidCommHttpInboundTransport({ port })], outbound: [new DidCommHttpOutboundTransport()] },
        connections: { autoAcceptConnections: true },
        credentials: {
          autoAcceptCredentials: DidCommAutoAcceptCredential.Always,
          credentialProtocols: [new DidCommCredentialV2Protocol({ credentialFormats: [new AnonCredsDidCommCredentialFormatService()] })],
        },
        proofs: {
          autoAcceptProofs: DidCommAutoAcceptProof.Always,
          proofProtocols: [new DidCommProofV2Protocol({ proofFormats: [proofFormat] })],
        },
        mediator: false,
        mediationRecipient: false,
        messagePickup: false,
      }),
    },
  })
}

type E2eAgent = ReturnType<typeof makeAgent>

interface Party {
  name: string
  agent: E2eAgent
  logger: CapturingLogger
}

// A wallet that borrows a SNARK sends its revoked credential on purpose, which Kanon auto-selection refuses to pick.
class BorrowingProofFormat extends KanonAnonCredsProofFormatService {
  public constructor(
    private readonly borrowing: () => boolean,
    private readonly asksPerson: () => boolean
  ) {
    super()
  }

  public override async processRequest(agentContext: AgentContext, options: DidCommProofFormatProcessOptions): Promise<void> {
    await super.processRequest(agentContext, options)
    if (this.asksPerson()) options.proofRecord.autoAcceptProof = DidCommAutoAcceptProof.Never
  }

  public override async acceptRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatAcceptRequestOptions<AnonCredsDidCommProofFormat>
  ): Promise<DidCommProofFormatCreateReturn> {
    if (!this.borrowing() || options.proofFormats?.anoncreds !== undefined) return super.acceptRequest(agentContext, options)
    const anoncreds = await this.selectCredentialsForRequest(agentContext, {
      proofRecord: options.proofRecord,
      requestAttachment: options.requestAttachment,
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    return super.acceptRequest(agentContext, { ...options, proofFormats: { anoncreds } })
  }
}

let cachedDeployment: Deployment | undefined
function deployment(): Deployment {
  if (cachedDeployment === undefined) cachedDeployment = JSON.parse(readFileSync((env as E2eEnv).deployment, 'utf8')) as Deployment
  return cachedDeployment
}
function vdrName(): string {
  return Object.keys(deployment().vdrs)[0]
}

// Holder side of a revoked wallet that borrows another holder's kanon_nonrev (REVOCATION.md section 8, the Thread 10 attack).
function attackable(wrapped: AnonCredsHolderService, original: AnonCredsHolderService, borrow: () => BorrowFn | undefined): AnonCredsHolderService {
  return new Proxy(wrapped, {
    get(target, prop, receiver): unknown {
      if (prop === 'createProof') {
        return async (ctx: AgentContext, options: CreateProofOptions): Promise<AnonCredsProof> => {
          const fn = borrow()
          if (fn === undefined) return target.createProof(ctx, options)
          const value = await fn(options.proofRequest)
          return original.createProof(ctx, {
            ...options,
            selectedCredentials: {
              ...options.selectedCredentials,
              selfAttestedAttributes: { ...options.selectedCredentials.selfAttestedAttributes, kanon_nonrev: value },
            },
          })
        }
      }
      const v: unknown = Reflect.get(target, prop, receiver)
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v
    },
  })
}

describe.skipIf(env === undefined)('KNR-2 cross-stack e2e on Besu QBFT (REVOCATION.md section 11 step 6)', () => {
  const e = env as E2eEnv
  const results: ScenarioResult[] = []
  const metrics: Record<string, unknown> = {}
  const webhooks: Array<{ agent: string; topic: string; payload: Record<string, unknown> }> = []
  const rpcCalls: Array<{ url: string; method: string }> = []
  const nonRevCalls: Array<{ tx: Record<string, unknown>; block: unknown }> = []
  const kanonNonRevSeen: string[] = []
  let hookServer: Server
  let provider: JsonRpcProvider
  let g: VdrGovernance
  let startBlock = 0
  const gasByCall: Record<string, number[]> = {}

  const prover = new TimedProver(
    (() => {
      const circuit = pinnedCircuit((JSON.parse(readFileSync(join(CIRCUIT_DIR, 'manifest.json'), 'utf8')) as { vkeyHash: string }).vkeyHash)
      return new SnarkjsKanonProver({ circuit, load: nodeFileLoader({ wasm: join(CIRCUIT_DIR, circuit.files.wasm), zkey: join(CIRCUIT_DIR, circuit.files.zkey) }) })
    })()
  )
  const kanonFormat = new KanonAnonCredsProofFormatService()
  const plainFormat = new AnonCredsDidCommProofFormatService()
  let alice: Party
  let bob: Party
  let carol: Party
  let credoVerifier: Party
  let credoPlain: Party
  let credoLag: Party
  let aliceBorrow: BorrowFn | undefined
  let aliceAsksPerson = false

  const schemaUuid = uuidV4()
  const schemaAttrs = ['name', 'degree', 'age']
  const schools = { A: 'school-a', B: 'school-b', C: 'school-c' } as const
  const orgUuid = (s: keyof typeof schools): string => e.agents[schools[s]].orgUuid as string
  const did = (s: keyof typeof schools): string => buildOrgDid(vdrName(), orgUuid(s))
  const credDefIds: Partial<Record<'A' | 'B', string>> = {}
  const conns: Record<string, { holderConnId: string; acapyConnId: string }> = {}
  const credoConns: Record<string, string> = {}
  interface Issued {
    school: 'A' | 'B'
    holder: Party
    credExId: string
    credentialId: string
    values: Record<string, string>
    activationMs?: number
    index?: number
  }
  const issued: Record<string, Issued> = {}

  async function scenario(sid: string, title: string, fn: (note: (s: string) => void) => Promise<Status | void>): Promise<void> {
    const detail: string[] = []
    const t = performance.now()
    let status: Status = 'pass'
    try {
      status = (await fn((s) => detail.push(s))) ?? 'pass'
    } catch (err) {
      status = err instanceof NotRun ? 'not run' : 'fail'
      detail.push(err instanceof Error ? err.message : String(err))
    }
    results.push({ id: sid, title, status, detail, ms: Math.round(performance.now() - t) })
    console.log(`[${status.toUpperCase()}] ${sid} ${title}${detail.length ? `\n    ${detail.join('\n    ')}` : ''}`)
  }

  function need(cond: unknown, what: string): void {
    if (!cond) throw new NotRun(`prerequisite missing: ${what}`)
  }

  function check(cond: unknown, what: string): void {
    if (!cond) throw new Error(`check failed: ${what}`)
  }

  async function acapy<T = Record<string, unknown>>(agent: keyof E2eEnv['agents'], method: string, path: string, body?: unknown): Promise<{ status: number; body: T; text: string }> {
    const res = await fetch(`${e.agents[agent].admin}${path}`, {
      method,
      headers: { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    const text = await res.text()
    let parsed: unknown = text
    try {
      parsed = JSON.parse(text)
    } catch {
      parsed = text
    }
    return { status: res.status, body: parsed as T, text }
  }

  function voter(i: number): HDNodeWallet {
    return HDNodeWallet.fromPhrase(MNEMONIC, undefined, `m/44'/60'/0'/0/${i}`).connect(provider)
  }

  const GOVERNOR = new Interface([
    'function hashProposal(address[] targets, uint256[] values, bytes[] calldatas, bytes32 descriptionHash) view returns (uint256)',
    'function propose(address[] targets, uint256[] values, bytes[] calldatas, string description) returns (uint256)',
    'function proposalSnapshot(uint256 proposalId) view returns (uint256)',
    'function proposalDeadline(uint256 proposalId) view returns (uint256)',
    'function proposalEta(uint256 proposalId) view returns (uint256)',
    'function castVote(uint256 proposalId, uint8 support) returns (uint256)',
    'function queue(address[] targets, uint256[] values, bytes[] calldatas, bytes32 descriptionHash) returns (uint256)',
    'function execute(address[] targets, uint256[] values, bytes[] calldatas, bytes32 descriptionHash) payable returns (uint256)',
    'function quorumNumerator() view returns (uint256)',
    'function quorum(uint256 timepoint) view returns (uint256)',
  ])

  async function waitBlockAfter(block: bigint): Promise<void> {
    while (BigInt(await provider.getBlockNumber()) <= block) await sleep(1000)
  }

  async function waitTimestamp(ts: bigint): Promise<void> {
    for (;;) {
      const latest = await provider.getBlock('latest')
      if (latest !== null && BigInt(latest.timestamp) >= ts) return
      await sleep(1000)
    }
  }

  // Besu has no hardhat_mine or evm_increaseTime, so every governance step waits for real blocks.
  async function govern(calls: GovernanceCall[], description: string): Promise<number> {
    const t = performance.now()
    const voters = [1, 2, 3].map(voter)
    const targets = calls.map((c) => c.target)
    const values = calls.map(() => 0n)
    const datas = calls.map((c) => c.data)
    const desc = `${description} ${uuidV4()}`
    const descHash = id(desc)
    const gov = (w: HDNodeWallet): Contract => new Contract(g.governor, GOVERNOR, w)
    const proposalId = BigInt(await gov(voters[0]).hashProposal(targets, values, datas, descHash))
    await (await gov(voters[0]).propose(targets, values, datas, desc, { gasPrice: 0n })).wait()
    await waitBlockAfter(BigInt(await gov(voters[0]).proposalSnapshot(proposalId)))
    await Promise.all(voters.map(async (v) => (await gov(v).castVote(proposalId, 1, { gasPrice: 0n })).wait()))
    await waitBlockAfter(BigInt(await gov(voters[0]).proposalDeadline(proposalId)))
    await (await gov(voters[0]).queue(targets, values, datas, descHash, { gasPrice: 0n })).wait()
    await waitTimestamp(BigInt(await gov(voters[0]).proposalEta(proposalId)) + 1n)
    await (await gov(voters[0]).execute(targets, values, datas, descHash, { gasPrice: 0n })).wait()
    const ms = Math.round(performance.now() - t)
    ;((metrics.governanceProposalMs ??= []) as number[]).push(ms)
    return ms
  }

  async function connectAcapy(holder: Party, agentName: keyof E2eEnv['agents']): Promise<{ holderConnId: string; acapyConnId: string }> {
    const key = `${holder.name}->${agentName}`
    if (conns[key] !== undefined) return conns[key]
    const inv = await acapy<{ invitation_url: string; invi_msg_id: string }>(agentName, 'POST', '/out-of-band/create-invitation?auto_accept=true', {
      handshake_protocols: ['https://didcomm.org/didexchange/1.0'],
      use_public_did: false,
    })
    check(inv.status === 200, `create-invitation on ${agentName}: ${inv.text}`)
    const { connectionRecord } = await holder.agent.didcomm.oob.receiveInvitationFromUrl(inv.body.invitation_url, {
      label: holder.name,
      autoAcceptConnection: true,
      autoAcceptInvitation: true,
    })
    check(connectionRecord !== undefined, 'holder created a connection record')
    const holderConnId = (connectionRecord as { id: string }).id
    await holder.agent.didcomm.connections.returnWhenIsConnected(holderConnId, { timeoutMs: 30_000 })
    const acapyConnId = await until(`ACA-Py ${agentName} connection active`, async () => {
      const r = await acapy<{ results: Array<{ connection_id: string; state: string }> }>(agentName, 'GET', `/connections?invitation_msg_id=${inv.body.invi_msg_id}`)
      const c = r.body.results?.find((x) => x.state === 'active' || x.state === 'completed')
      return c?.connection_id
    })
    conns[key] = { holderConnId, acapyConnId }
    return conns[key]
  }

  async function connectCredo(holder: Party, verifier: Party): Promise<string> {
    const key = `${holder.name}->${verifier.name}`
    if (credoConns[key] !== undefined) return credoConns[key]
    const oob = await verifier.agent.didcomm.oob.createInvitation({ autoAcceptConnection: true })
    await holder.agent.didcomm.oob.receiveInvitation(oob.outOfBandInvitation, { label: holder.name, autoAcceptConnection: true, autoAcceptInvitation: true })
    const verifierConnId = await until(`${verifier.name} connection to ${holder.name}`, async () => {
      const cs = await verifier.agent.didcomm.connections.findAllByOutOfBandId(oob.id)
      return cs.find((c) => c.isReady)?.id
    })
    credoConns[key] = verifierConnId
    return verifierConnId
  }

  async function issue(label: string, school: 'A' | 'B', holder: Party, values: Record<string, string>): Promise<Issued> {
    const credDefId = credDefIds[school]
    need(credDefId, `school ${school} cred def`)
    const { acapyConnId } = await connectAcapy(holder, schools[school])
    const offer = await acapy<{ cred_ex_id: string; thread_id: string }>(schools[school], 'POST', '/issue-credential-2.0/send-offer', {
      connection_id: acapyConnId,
      auto_issue: true,
      auto_remove: false,
      credential_preview: {
        '@type': 'https://didcomm.org/issue-credential/2.0/credential-preview',
        attributes: Object.entries(values).map(([name, value]) => ({ name, value })),
      },
      filter: { anoncreds: { cred_def_id: credDefId } },
    })
    check(offer.status === 200, `send-offer: ${offer.text}`)
    const record = await until(`${holder.name} stores ${label}`, async () => {
      const rs = await holder.agent.didcomm.credentials.findAllByQuery({ threadId: offer.body.thread_id })
      const r = rs[0]
      if (r?.state === DidCommCredentialState.Abandoned) throw new Error(`holder abandoned ${label}: ${r.errorMessage ?? ''}`)
      return r !== undefined && (r.state === DidCommCredentialState.Done || r.state === DidCommCredentialState.CredentialReceived) && r.credentials.length > 0 ? r : undefined
    }, 90_000)
    const out: Issued = { school, holder, credExId: offer.body.cred_ex_id, credentialId: record.credentials[0].credentialRecordId, values }
    issued[label] = out
    return out
  }

  async function activate(label: string): Promise<number> {
    const c = issued[label]
    const t = performance.now()
    const status = await until(`${label} active on the holder`, async () => {
      const [s] = await c.holder.agent.modules.kanon.syncRevocation(c.credentialId)
      if (s?.state === 'failed') throw new Error(`activation failed: ${s.error ?? ''}`)
      return s?.state === 'active' ? s : undefined
    }, 120_000, 1000)
    c.activationMs = Math.round(performance.now() - t)
    c.index = status.leafIndex
    return c.activationMs
  }

  function diplomaRequest(credDefId: string, reveal: string[] = ['name', 'degree'], withPredicate = true): {
    name: string
    version: string
    requested_attributes: Record<string, { name: string; restrictions: Array<{ cred_def_id: string }> }>
    requested_predicates: Record<string, { name: string; p_type: '>='; p_value: number; restrictions: Array<{ cred_def_id: string }> }>
  } {
    return {
      name: 'diploma check',
      version: '1.0',
      requested_attributes: Object.fromEntries(reveal.map((a) => [a, { name: a, restrictions: [{ cred_def_id: credDefId }] }])),
      requested_predicates: withPredicate ? { adult: { name: 'age', p_type: '>=', p_value: 18, restrictions: [{ cred_def_id: credDefId }] } } : {},
    }
  }

  interface Outcome {
    verified: boolean | null
    reason: string
    nonRev?: string
    presExId?: string
    revealedName?: string
  }

  interface Ask {
    /** Unix seconds. Left out asks about now. */
    asOf?: number
    nonce?: string
    /** What the person at the holder does with a request that is not accepted automatically. */
    answer?: (proofExchangeRecordId: string) => Promise<unknown>
  }

  async function receivedRequest(holder: Party, threadId: string): Promise<string> {
    return until(`${holder.name} receives the proof request`, async () => {
      const [r] = await holder.agent.didcomm.proofs.findAllByQuery({ threadId })
      return r?.state === DidCommProofState.RequestReceived ? r.id : undefined
    }, 30_000)
  }

  async function verifyAcapy(
    verifier: 'verifier' | 'verifier-lag',
    holder: Party,
    request: ReturnType<typeof diplomaRequest>,
    prepared = true,
    ask: Ask = {}
  ): Promise<Outcome> {
    const { acapyConnId } = await connectAcapy(holder, verifier)
    let proofRequest: unknown = request
    if (prepared) {
      const p = await acapy<{ proof_request: unknown }>(verifier, 'POST', '/did-kanon/v2/proof-request/prepare', {
        proof_request: ask.nonce === undefined ? request : { ...request, nonce: ask.nonce },
        as_of: ask.asOf,
      })
      check(p.status === 200, `prepare: ${p.text}`)
      proofRequest = p.body.proof_request
    }
    const sent = await acapy<{ pres_ex_id: string; thread_id: string }>(verifier, 'POST', '/present-proof-2.0/send-request', {
      connection_id: acapyConnId,
      presentation_request: { anoncreds: proofRequest },
      auto_verify: true,
      auto_remove: false,
    })
    check(sent.status === 200, `send-request: ${sent.text}`)
    if (ask.answer !== undefined) await ask.answer(await receivedRequest(holder, sent.body.thread_id))
    try {
      return await until(`ACA-Py ${verifier} result`, async () => {
        const r = await acapy<{ state: string; verified?: string; verified_msgs?: string[]; error_msg?: string; by_format?: { pres?: { anoncreds?: AnonCredsProof } } }>(
          verifier,
          'GET',
          `/present-proof-2.0/records/${sent.body.pres_ex_id}`
        )
        if (r.body.state === 'abandoned') return { verified: false, reason: `abandoned: ${r.body.error_msg ?? ''}` }
        if (r.body.verified === undefined) return undefined
        const shown = r.body.by_format?.pres?.anoncreds?.requested_proof
        return {
          verified: r.body.verified === 'true',
          reason: (r.body.verified_msgs ?? []).join(' | '),
          nonRev: shown?.self_attested_attrs?.kanon_nonrev,
          presExId: sent.body.pres_ex_id,
          revealedName: shown?.revealed_attrs?.name?.raw,
        }
      }, 90_000)
    } catch (err) {
      const holderRecords = await holder.agent.didcomm.proofs.findAllByQuery({ threadId: sent.body.thread_id })
      return { verified: null, reason: `no verification result (${String(err)}); holder state ${holderRecords[0]?.state ?? 'none'}: ${holderRecords[0]?.errorMessage ?? holder.logger.errors.at(-1) ?? ''}` }
    }
  }

  async function verifyCredo(verifier: Party, holder: Party, request: ReturnType<typeof diplomaRequest>, timeoutMs = 90_000, ask: Ask = {}): Promise<Outcome> {
    const connectionId = await connectCredo(holder, verifier)
    const before = verifier.logger.warnings.length
    const anoncredsRequest = ask.asOf === undefined ? request : verifier.agent.modules.kanon.prepareProofRequest(request, { asOf: BigInt(ask.asOf) })
    const nonceSource = verifier.agent.dependencyManager.resolve<AnonCredsHolderService>(AnonCredsHolderServiceSymbol)
    const fixedNonce = ask.nonce === undefined ? undefined : vi.spyOn(nonceSource, 'generateNonce').mockReturnValue(ask.nonce)
    const rec = await verifier.agent.didcomm.proofs
      .requestProof({ connectionId, protocolVersion: 'v2', proofFormats: { anoncreds: anoncredsRequest } })
      .finally(() => fixedNonce?.mockRestore())
    if (ask.answer !== undefined) await ask.answer(await receivedRequest(holder, rec.threadId))
    try {
      const done = await until(`${verifier.name} result`, async () => {
        const r = await verifier.agent.didcomm.proofs.getById(rec.id)
        if (r.isVerified !== undefined || r.state === DidCommProofState.Abandoned) return r
        return undefined
      }, timeoutMs)
      const reason = verifier.logger.warnings.slice(before).filter((w) => w.includes('VER-')).join(' | ') || done.errorMessage || ''
      let shown: AnonCredsProof['requested_proof'] | undefined
      try {
        const fd = await verifier.agent.didcomm.proofs.getFormatData(rec.id)
        shown = (fd.presentation as { anoncreds?: AnonCredsProof } | undefined)?.anoncreds?.requested_proof
      } catch {
        shown = undefined
      }
      return { verified: done.isVerified === true, reason, nonRev: shown?.self_attested_attrs?.kanon_nonrev, revealedName: shown?.revealed_attrs?.name?.raw }
    } catch (err) {
      const holderRecords = await holder.agent.didcomm.proofs.findAllByQuery({ threadId: rec.threadId })
      return { verified: null, reason: `no verification result (${String(err)}); holder state ${holderRecords[0]?.state ?? 'none'}: ${holderRecords[0]?.errorMessage ?? holder.logger.errors.at(-1) ?? ''}` }
    }
  }

  const datedVerifiers: Array<[string, (holder: Party, request: ReturnType<typeof diplomaRequest>, ask: Ask) => Promise<Outcome>]> = [
    ['ACA-Py', (holder, request, ask) => verifyAcapy('verifier', holder, request, true, ask)],
    ['Credo', (holder, request, ask) => verifyCredo(credoVerifier, holder, request, 90_000, ask)],
  ]

  async function presentationStatus(presExId: string | undefined): Promise<{ ok: boolean; status: string | null }> {
    const r = await acapy<{ ok: boolean; status: string | null }>('verifier', 'POST', `/did-kanon/v2/presentations/${presExId}/check`)
    check(r.status === 200, `presentation check: ${r.text}`)
    return r.body
  }

  function accept(holder: Party, anoncreds?: KanonSelectedCredentials): (proofExchangeRecordId: string) => Promise<unknown> {
    return (proofExchangeRecordId) =>
      holder.agent.didcomm.proofs.acceptRequest({ proofExchangeRecordId, proofFormats: anoncreds === undefined ? undefined : { anoncreds } })
  }

  /** Tries to accept, keeps the holder's error code in `codes` and then declines. */
  function refusedThenDeclined(holder: Party, codes: string[], shareRevoked?: string[]): (proofExchangeRecordId: string) => Promise<unknown> {
    return async (proofExchangeRecordId) => {
      try {
        await accept(holder, shareRevoked === undefined ? undefined : await selectRevoked(holder, proofExchangeRecordId, shareRevoked))(proofExchangeRecordId)
        codes.push('accepted')
      } catch (err) {
        codes.push((err as { code?: string }).code ?? String(err))
        await holder.agent.didcomm.proofs.declineRequest({ proofExchangeRecordId, sendProblemReport: true })
      }
    }
  }

  async function selectRevoked(holder: Party, proofExchangeRecordId: string, shareRevoked: string[]): Promise<KanonSelectedCredentials> {
    const { proofFormats } = await holder.agent.didcomm.proofs.selectCredentialsForRequest({
      proofExchangeRecordId,
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    return { ...(proofFormats.anoncreds as KanonSelectedCredentials), shareRevoked }
  }

  function expectOutcome(note: (s: string) => void, label: string, o: Outcome, verified: boolean, reason?: RegExp): void {
    note(`${label}: verified=${String(o.verified)}${o.reason ? ` (${o.reason.slice(0, 400)})` : ''}`)
    if (o.nonRev !== undefined && o.nonRev.length > 20) kanonNonRevSeen.push(o.nonRev)
    check(o.verified === verified, `${label} expected verified=${verified}`)
    if (reason !== undefined) check(reason.test(o.reason), `${label} reason matches ${reason}`)
  }

  async function revocationState(school: 'A' | 'B', credExId: string): Promise<{ index: number | null; state: string; txs?: Array<Record<string, unknown>>; revoked_at: number | null }> {
    const r = await acapy<{ index: number | null; state: string; txs?: Array<Record<string, unknown>>; revoked_at: number | null }>(schools[school], 'GET', `/did-kanon/v2/revocation/${credExId}`)
    check(r.status === 200, `revocation status: ${r.text}`)
    return r.body
  }

  async function revoke(school: 'A' | 'B', credExId: string): Promise<{ block: number; timestamp: number }> {
    const r = await acapy(schools[school], 'POST', '/did-kanon/v2/revocation/revoke', { cred_ex_ids: [credExId] })
    check(r.status === 200, `revoke: ${r.text}`)
    const s = await revocationState(school, credExId)
    check(s.state === 'revoked', `record state revoked, got ${s.state}`)
    check(s.revoked_at !== null, 'a revoke date on chain')
    const head = await provider.getBlock('latest')
    return { block: head?.number ?? 0, timestamp: head?.timestamp ?? 0 }
  }

  beforeAll(async () => {
    const network = Network.from(Number(deployment().chainId))
    provider = new JsonRpcProvider(e.rpc, network, { staticNetwork: network, cacheTimeout: -1 })
    startBlock = await provider.getBlockNumber()
    g = await vdrGovernance(provider as never, deployment().resolverRegistry, vdrName(), [] as never)

    const revocationRegistry = deployment().vdrs[vdrName()].revocationRegistry.toLowerCase()
    const verifySelector = abiOf('registries', 'KanonRevocationRegistry').getFunction('verifyNonRevocation')?.selector
    const send = JsonRpcProvider.prototype.send
    vi.spyOn(JsonRpcProvider.prototype, 'send').mockImplementation(async function (this: JsonRpcProvider, method: string, params: unknown[] | Record<string, unknown>) {
      rpcCalls.push({ url: this._getConnection().url, method })
      if (method === 'eth_call' && Array.isArray(params)) {
        const tx = params[0] as { to?: string; data?: string }
        if (tx.to?.toLowerCase() === revocationRegistry && verifySelector !== undefined && tx.data?.startsWith(verifySelector)) nonRevCalls.push({ tx: { ...tx }, block: params[1] })
      }
      return send.call(this, method, params)
    })

    hookServer = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const [, agent, , topic] = (req.url ?? '').split('/')
        try {
          webhooks.push({ agent, topic, payload: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown> })
        } catch {
          webhooks.push({ agent, topic, payload: {} })
        }
        res.end('{}')
      })
    }).listen(e.webhookPort, '127.0.0.1')

    const mk = (name: string, port: number, rpcUrl: string, format: ProofFormat, holderProver?: KanonProver): Party => {
      const logger = new CapturingLogger()
      return { name, agent: makeAgent(name, port, rpcUrl, format, logger, holderProver), logger }
    }
    alice = mk('alice', 8680, `${PIN_PROXY}/alice`, new BorrowingProofFormat(() => aliceBorrow !== undefined, () => aliceAsksPerson), prover)
    bob = mk('bob', 8681, `${PIN_PROXY}/bob`, kanonFormat, prover)
    carol = mk('carol', 8682, `${PIN_PROXY}/carol`, kanonFormat, prover)
    credoVerifier = mk('credo-verifier', 8683, `${PIN_PROXY}/credo-verifier`, kanonFormat)
    credoPlain = mk('credo-plain-request', 8684, `${PIN_PROXY}/credo-plain`, plainFormat)
    credoLag = mk('credo-verifier-lag', 8685, LAG_PROXY, kanonFormat)
    for (const p of [alice, bob, carol, credoVerifier, credoPlain, credoLag]) await p.agent.initialize()
    for (const p of [alice, bob, carol]) await p.agent.modules.anoncreds.createLinkSecret({ setAsDefault: true })

    const aliceDm = alice.agent.dependencyManager
    aliceDm.registerInstance(
      AnonCredsHolderServiceSymbol,
      attackable(aliceDm.resolve<AnonCredsHolderService>(AnonCredsHolderServiceSymbol), aliceDm.resolve<AnonCredsHolderService>(OriginalAnonCredsHolderServiceSymbol), () => aliceBorrow)
    )
    carol.agent.dependencyManager.registerInstance(AnonCredsHolderServiceSymbol, carol.agent.dependencyManager.resolve<AnonCredsHolderService>(OriginalAnonCredsHolderServiceSymbol))
  })

  afterAll(async () => {
    for (const p of [alice, bob, carol, credoVerifier, credoPlain, credoLag]) await p?.agent.shutdown().catch(() => undefined)
    hookServer?.close()
    provider?.destroy()
    await terminateSnarkjs()
    vi.restoreAllMocks()
  })

  it('runs every scenario and writes the report', async () => {
    const dep = deployment()
    const vdr = dep.vdrs[vdrName()]

    await scenario('S01', 'Kanon governance registered the VDR in the resolver registry (deploy-local.ts)', async (note) => {
      const resolver = new Contract(dep.resolverRegistry, abiOf('resolver', 'KanonResolverRegistry'), provider)
      check(String(await resolver.infoOf(vdrName())).toLowerCase() === vdr.info.toLowerCase(), 'infoOf(vdr) is the deployed info contract')
      const logs = await resolver.queryFilter(resolver.filters.VdrRegistered(), 0)
      check(logs.length === 1, `one VdrRegistered event, got ${logs.length}`)
      const tx = await provider.getTransaction(logs[0].transactionHash)
      check(tx?.to?.toLowerCase() === dep.kanon.governor.toLowerCase(), 'VdrRegistered came from a Kanon governor execute()')
      const membership = new Contract(dep.kanon.membership, ['function getPastTotalSupply(uint256) view returns (uint256)'], provider)
      const kanonGov = new Contract(dep.kanon.governor, GOVERNOR, provider)
      const past = (await provider.getBlockNumber()) - 1
      const members = Number(await membership.getPastTotalSupply(past))
      const quorum = Number(await kanonGov.quorumNumerator())
      const votesNeeded = Number(await kanonGov.quorum(past))
      note(`VdrRegistered in block ${logs[0].blockNumber}, tx to Kanon governor. Kanon members=${members}, quorumNumerator=${quorum}, votes needed=${votesNeeded} (D5)`)
      check(members === 3 && quorum === 50 && votesNeeded === 2, 'Kanon governance has 3 members and needs 2 FOR votes')
    })

    await scenario('S02', 'VDR governance registers schools A, B, C, a governed schema, and grants it to A and B (one proposal)', async (note) => {
      const caps = { canRegisterDid: true, canCreateOwnSchemas: false, canIssue: true }
      const ms = await govern(
        [
          registerOrgCall(g, orgUuid('A'), e.agents['school-a'].address as string, 'School A', caps),
          registerOrgCall(g, orgUuid('B'), e.agents['school-b'].address as string, 'School B', caps),
          registerOrgCall(g, orgUuid('C'), e.agents['school-c'].address as string, 'School C (no grant)', caps),
          registerGovernedSchemaCall(g, schemaUuid, 'StateDiploma', '1.0', schemaAttrs),
          setGrantCall(g, g.governanceOrgUuid, schemaUuid, orgUuid('A'), STATUS.APPROVED),
          setGrantCall(g, g.governanceOrgUuid, schemaUuid, orgUuid('B'), STATUS.APPROVED),
        ],
        'e2e: register schools and the governed schema'
      )
      for (const s of ['school-a', 'school-b', 'school-c'] as const) {
        const r = await acapy<{ status?: string }>(s, 'GET', '/did-kanon/v2/org')
        note(`${s} GET /org: ${r.text.slice(0, 200)}`)
        check(r.status === 200 && /APPROVED/.test(r.text), `${s} org APPROVED on chain`)
      }
      note(`proposal took ${ms} ms on 5 s blocks`)
    })

    let didsPending = false
    const schemaId = (): string => `${buildOrgDid(vdrName(), g.governanceOrgUuid)}/anoncreds/v0/SCHEMA/${schemaUuid}`
    async function createCredDef(school: 'A' | 'B' | 'C', tag: string): Promise<{ status: number; text: string; id?: string }> {
      const r = await acapy<{ credential_definition_state?: { state: string; credential_definition_id?: string } }>(schools[school], 'POST', '/anoncreds/credential-definition', {
        credential_definition: { issuerId: did(school), schemaId: schemaId(), tag },
        options: { support_revocation: false, kanon_revocable: true },
      })
      return { status: r.status, text: r.text, id: r.body.credential_definition_state?.credential_definition_id }
    }

    await scenario('S03', 'each school registers its DID through ACA-Py and it starts PENDING (D2)', async (note) => {
      const didRegistry = new Contract(vdr.didRegistry, abiOf('registries', 'KanonDidRegistry'), provider)
      check((await didRegistry.didApprovalRequired()) === true, 'didApprovalRequired is true by default')
      for (const s of ['A', 'B', 'C'] as const) {
        const r = await acapy(schools[s], 'POST', '/did-kanon/v2/did', {})
        note(`${schools[s]} POST /did -> ${r.status} ${r.text.slice(0, 160)}`)
        check(r.status === 201 && /PENDING/.test(r.text), `${schools[s]} DID registered PENDING`)
      }
      didsPending = true
      const resolved = await credoVerifier.agent.dids.resolve(did('A'))
      check((resolved.didDocumentMetadata as { kanon?: { didStatus?: string } }).kanon?.didStatus === 'PENDING', 'Credo resolves school A DID as PENDING')
    })

    await scenario('S04', 'registerCredDef is refused while the issuer DID is PENDING (D3)', async (note) => {
      need(didsPending, 'school DIDs registered PENDING')
      const r = await createCredDef('A', 'pending-did')
      note(`school-a cred def with PENDING DID -> ${r.status} ${r.text.slice(0, 300)}`)
      check(r.status >= 400 && r.id === undefined, 'refused')
    })

    await scenario('S05', 'VDR governance approves the three DIDs in one proposal (setDidStatus batch)', async (note) => {
      const ms = await govern(approveDidCalls(g, [orgUuid('A'), orgUuid('B'), orgUuid('C')]), 'e2e: approve school DIDs')
      for (const s of ['A', 'B', 'C'] as const) {
        const resolved = await credoVerifier.agent.dids.resolve(did(s))
        const status = (resolved.didDocumentMetadata as { kanon?: { didStatus?: string } }).kanon?.didStatus
        note(`${did(s)} didStatus=${status}`)
        check(status === 'APPROVED', `${s} APPROVED`)
      }
      note(`proposal took ${ms} ms`)
    })

    await scenario('S06', 'schools A and B create revocable cred defs (kanon_revocable, one registry each)', async (note) => {
      for (const s of ['A', 'B'] as const) {
        const r = await createCredDef(s, `diploma-${s.toLowerCase()}`)
        note(`${schools[s]} -> ${r.status} ${r.id ?? r.text.slice(0, 300)}`)
        check(r.status === 200 && r.id !== undefined, `${s} cred def finished`)
        credDefIds[s] = r.id
        const resolved = await credoVerifier.agent.modules.anoncreds.getCredentialDefinition(r.id as string)
        const meta = resolved.credentialDefinitionMetadata as { kanon?: { revocation?: { revRegId: string; graceSeconds: number }; authorization?: Record<string, unknown> } }
        check(meta.kanon?.revocation?.revRegId !== undefined, 'metadata.kanon.revocation present')
        check(meta.kanon?.authorization?.did === 'APPROVED' && meta.kanon.authorization.authorized === true, 'authorization did layer APPROVED and authorized')
        check((resolved.credentialDefinition as { value: Record<string, unknown> }).value.revocation === undefined, 'no CL_ACCUM revocation key')
        metrics[`credDefValueBytes${s}`] = JSON.stringify((resolved.credentialDefinition as { value: unknown }).value).length
        metrics.graceSeconds = meta.kanon?.revocation?.graceSeconds
        note(`revRegId ${meta.kanon?.revocation?.revRegId}, graceSeconds ${meta.kanon?.revocation?.graceSeconds}`)
      }
    })

    await scenario('S07', 'an org with no grant is rejected at cred def registration (school C)', async (note) => {
      const r = await createCredDef('C', 'no-grant')
      note(`school-c -> ${r.status} ${r.text.slice(0, 300)}`)
      check(r.status >= 400 && r.id === undefined, 'refused')
    })

    await scenario('S08', 'issue over DIDComm (ACA-Py issuer to Credo holders) and holders activate', async (note) => {
      need(credDefIds.A && credDefIds.B, 'cred defs A and B')
      const plan = [
        ['A-alice', 'A', alice, { name: 'Alice', degree: 'BSc', age: '25' }],
        ['A-bob', 'A', bob, { name: 'Bob', degree: 'BSc', age: '30' }],
        ['B-bob', 'B', bob, { name: 'Bob', degree: 'MSc', age: '30' }],
        ['B-alice', 'B', alice, { name: 'Alice', degree: 'MSc', age: '25' }],
      ] as const
      for (const [label, school, holder, values] of plan) {
        await issue(label, school, holder, values)
        const ms = await activate(label)
        // ACA-Py settles its record one receipt poll after the leaf lands, so it can trail the holder.
        const s = await until(`${label} active on the issuer`, async () => {
          const r = await revocationState(issued[label].school, issued[label].credExId)
          return r.state === 'active' ? r : undefined
        }, 10_000, 200)
        note(`${label}: holder active at index ${issued[label].index} after ${ms} ms, issuer record ${s.state} index ${s.index}`)
        check(s.state === 'active' && s.index === issued[label].index, 'issuer and holder agree on the leaf index')
      }
      metrics.activationLatencyMs = Object.fromEntries(Object.entries(issued).map(([k, v]) => [k, v.activationMs]))
    })

    await scenario('S09', '(a) every live credential verifies on the ACA-Py and the Credo verifier', async (note) => {
      need(issued['A-alice']?.index !== undefined && issued['B-bob']?.index !== undefined, 'issued and active credentials')
      for (const [label, holder] of [['A-alice', alice], ['A-bob', bob], ['B-bob', bob], ['B-alice', alice]] as const) {
        const req = diplomaRequest(credDefIds[issued[label].school] as string)
        expectOutcome(note, `${label} on ACA-Py`, await verifyAcapy('verifier', holder, req), true)
        expectOutcome(note, `${label} on Credo`, await verifyCredo(credoVerifier, holder, req), true)
      }
    })

    await scenario('S10', '(d) a proof request without the kanon_nonrev referent is rejected', async (note) => {
      need(issued['A-bob']?.index !== undefined, 'A-bob active')
      const req = diplomaRequest(credDefIds.A as string)
      expectOutcome(note, 'ACA-Py, plain request', await verifyAcapy('verifier', bob, req, false), false, /kanon_rev_missing/)
      expectOutcome(note, 'Credo, plain request (stock format service, Kanon verifier service)', await verifyCredo(credoPlain, bob, req), false, /kanon_rev_missing/)
    })

    await scenario('S11', '(f) a stock wallet credential (no kanon:hc1 prefix) is unbound and rejected', async (note) => {
      need(credDefIds.A, 'cred def A')
      const c = await issue('A-carol', 'A', carol, { name: 'Carol', degree: 'BA', age: '40' })
      const s = await until('issuer marks the leaf record', async () => {
        const st = await revocationState('A', c.credExId)
        return st.state === 'committed' ? undefined : st
      })
      note(`issuer KNR-2 record state=${s.state} index=${String(s.index)}`)
      check(s.state === 'unbound' && s.index === null, 'unbound, no leaf')
      const hook = await until('kanon::revocation::unbound webhook', async () =>
        webhooks.find((w) => w.agent === 'school-a' && JSON.stringify(w.payload).includes(c.credExId) && JSON.stringify(w).includes('unbound'))
      )
      note(`webhook topic=${hook.topic} payload=${JSON.stringify(hook.payload).slice(0, 200)}`)
      check((await carol.agent.modules.kanon.revocationStatus(c.credentialId)) === null, 'the stock holder keeps no KNR-2 record')
      const req = diplomaRequest(credDefIds.A as string)
      expectOutcome(note, 'Carol on ACA-Py', await verifyAcapy('verifier', carol, req), false, /kanon_ver002/)
      expectOutcome(note, 'Carol on Credo', await verifyCredo(credoVerifier, carol, req), false, /VER-002/)
    })

    await scenario('S12', '(h) two presentations of the same credential share no public value except the root', async (note) => {
      need(issued['A-bob']?.index !== undefined, 'A-bob active')
      const req = diplomaRequest(credDefIds.A as string)
      const one = await verifyCredo(credoVerifier, bob, req)
      const two = await verifyCredo(credoVerifier, bob, req)
      check(one.verified === true && two.verified === true && one.nonRev !== undefined && two.nonRev !== undefined, 'both verified and carry kanon_nonrev')
      const [w1, w2] = [decodeNonRevocationWire(one.nonRev as string), decodeNonRevocationWire(two.nonRev as string)]
      const [e1, e2] = [w1.entries[0], w2.entries[0]] as NonRevocationProofEntry[]
      const shared: string[] = []
      if (w1.tagSalt === w2.tagSalt) shared.push('tagSalt')
      if (w1.presentationTag === w2.presentationTag) shared.push('presentationTag')
      const proofWords = new Set(e1.proof)
      if (e2.proof.some((p) => proofWords.has(p))) shared.push('proof word')
      note(`root equal: ${e1.root === e2.root}, credDefId equal: ${e1.credDefId === e2.credDefId} (both fixed by the request), shared holder values: ${shared.join(', ') || 'none'}`)
      check(shared.length === 0, 'no tagSalt, presentationTag or proof word repeats')
      check(e1.root === e2.root, 'same root (no revocation in between)')
      metrics.kanonNonRevWireChars = one.nonRev?.length
      metrics.proofWords = e1.proof.length
    })

    await scenario('S13', '(g) an RPC whose head is more than 30 s behind is rejected (kanon_rev_rpc)', async (note) => {
      need(issued['A-bob']?.index !== undefined, 'A-bob active')
      const lagProvider = new JsonRpcProvider(LAG_PROXY, Network.from(Number(dep.chainId)), { staticNetwork: true, cacheTimeout: -1 })
      const lagged = await lagProvider.getBlock('latest')
      lagProvider.destroy()
      const lagSeconds = Math.round(Date.now() / 1000) - (lagged?.timestamp ?? 0)
      note(`lag proxy head is block ${lagged?.number}, ${lagSeconds} s old`)
      check(lagSeconds > 30, 'proxy head older than 30 s')
      const req = diplomaRequest(credDefIds.A as string)
      expectOutcome(note, 'ACA-Py verifier on the lagging RPC', await verifyAcapy('verifier-lag', bob, req), false, /kanon_rev_rpc/)
      expectOutcome(note, 'Credo verifier on the lagging RPC', await verifyCredo(credoLag, bob, req), false, /kanon_rev_rpc|VER-001 failed: rpc head \d+ is \d+ s old/)
    })

    let revokedAt: { block: number; timestamp: number } | undefined
    await scenario('S14', '(b) school A revokes Alice: a stale-root proof passes inside grace, is rejected after grace, Bob stays OK', async (note) => {
      need(issued['A-alice']?.index !== undefined, 'A-alice active')
      const head = await provider.getBlockNumber()
      await fetch(`${PIN_PROXY}/__pin?block=${head}&path=/alice&fresh=1`)
      note(`alice's RPC view pinned at block ${head} with a fresh timestamp (a lying RPC, the holder staleHead check cannot see it)`)
      const req = diplomaRequest(credDefIds.A as string)
      try {
        const t = performance.now()
        revokedAt = await revoke('A', issued['A-alice'].credExId)
        metrics.revokeRouteMs = Math.round(performance.now() - t)
        note(`revoked by cred_ex_id via ACA-Py, revoke date on chain, revoke seen at block ${revokedAt.block}`)
        const insideAcapy = await verifyAcapy('verifier', alice, req)
        const insideCredo = await verifyCredo(credoVerifier, alice, req)
        const elapsed = (await provider.getBlock('latest'))?.timestamp ?? 0
        note(`inside grace (${elapsed - revokedAt.timestamp} s after revoke): ACA-Py verified=${String(insideAcapy.verified)}, Credo verified=${String(insideCredo.verified)} (accepted by design, REVOCATION.md section 7)`)
        check(insideAcapy.verified === true && insideCredo.verified === true, 'inside grace the previous-epoch root is still accepted')
        await waitTimestamp(BigInt(revokedAt.timestamp + Number(metrics.graceSeconds ?? 60) + 6))
        expectOutcome(note, 'Alice stale root on ACA-Py after grace', await verifyAcapy('verifier', alice, req), false, /kanon_rev_stale/)
        expectOutcome(note, 'Alice stale root on Credo after grace', await verifyCredo(credoVerifier, alice, req), false, /kanon_rev_stale/)
        expectOutcome(note, 'Bob (A) on ACA-Py after the revoke', await verifyAcapy('verifier', bob, req), true)
        expectOutcome(note, 'Bob (A) on Credo after the revoke', await verifyCredo(credoVerifier, bob, req), true)
      } finally {
        await fetch(`${PIN_PROXY}/__off?path=/alice`)
      }
      const [s] = await alice.agent.modules.kanon.syncRevocation(issued['A-alice'].credentialId)
      note(`alice syncs the real head: state=${s?.state}`)
      check(s?.state === 'revoked', 'holder shows revoked')
      const t = performance.now()
      const honest = await verifyCredo(credoVerifier, alice, req, 10_000)
      note(`honest revoked wallet asked again: verified=${String(honest.verified)} after ${Math.round(performance.now() - t)} ms ${honest.reason.slice(0, 200)}`)
      note(`alice warnings: ${alice.logger.warnings.slice(-3).map((x) => x.slice(0, 300)).join(' || ')}`)
      check(honest.verified === false && /abandoned: .*revoked/.test(honest.reason), 'a revoked honest wallet refuses with a problem report within 10 s')
      const refused = (await alice.agent.didcomm.proofs.findAllByQuery({ state: DidCommProofState.Abandoned })).filter((r) => r.errorMessage?.startsWith('credential_revoked: '))
      check(refused.length === 1, 'the revoked wallet abandons its own exchange with the reason')
      expectOutcome(note, 'revoked Alice on ACA-Py', await verifyAcapy('verifier', alice, req), false, /abandoned: .*revoked/)
    })

    await scenario('S15', "(c) Thread 10 attack: revoked Alice pairs her CL proof with Bob's SNARK, and cannot prove with Bob's leaf", async (note) => {
      need(revokedAt !== undefined, 'Alice revoked')
      aliceBorrow = async (proofRequest) => {
        const att = new DidCommAttachment({ id: 'relay', mimeType: 'application/json', data: new DidCommAttachmentData({ base64: JsonEncoder.toBase64(proofRequest) }) })
        const relayed = await kanonFormat.acceptRequest(bob.agent.context, { proofRecord: {} as DidCommProofExchangeRecord, requestAttachment: att, attachmentId: 'relay' })
        return relayed.attachment.getDataAsJson<AnonCredsProof>().requested_proof.self_attested_attrs.kanon_nonrev
      }
      try {
        const req = diplomaRequest(credDefIds.A as string)
        expectOutcome(note, "ACA-Py: Alice CL + Bob's relayed SNARK (different name)", await verifyAcapy('verifier', alice, req), false, /kanon_rev_invalid/)
        expectOutcome(note, "Credo: Alice CL + Bob's relayed SNARK (different name)", await verifyCredo(credoVerifier, alice, req), false, /kanon_rev_invalid/)
      } finally {
        aliceBorrow = undefined
      }

      const client = await alice.agent.dependencyManager.resolve(KanonClientService).client()
      const aRecord = await findRevocationRecord(alice.agent.context, { credentialId: issued['A-alice'].credentialId })
      const bRecord = await findRevocationRecord(bob.agent.context, { credentialId: issued['A-bob'].credentialId })
      need(aRecord !== null && bRecord !== null, 'holder records')
      const linkSecret = await alice.agent.dependencyManager.resolve(AnonCredsLinkSecretRepository).getByLinkSecretId(alice.agent.context, aRecord?.content.linkSecretId as string)
      const poseidon = await loadKanonPoseidon()
      const bIndex = bRecord?.content.leafIndex as number
      const synced = await syncCredential(client, poseidon, { credDefId: credDefIds.A as string, leafIndex: bIndex, leaf: BigInt(bRecord?.content.leaf as string) })
      let code = 'none'
      try {
        await createNonRevocationPresentation(prover, poseidon, {
          nonce: '424242',
          asOf: NOW,
          credentials: [
            {
              credDefId: credDefIds.A as string,
              attrNames: schemaAttrs,
              encodedValues: bRecord?.content.encodedValues as Record<string, string>,
              secret: { ...splitLinkSecret(linkSecret.value as string), blind: BigInt(aRecord?.content.blind as string) },
              leafIndex: bIndex,
              root: synced.root,
              path: synced.path,
              issuedAt: synced.issuedAt,
              revokedAt: synced.revokedAt,
              blockTimestamp: synced.blockTimestamp,
              referents: ['name'],
              revealed: ['name'],
              predicates: [],
            },
          ],
        })
      } catch (err) {
        code = (err as { code?: string }).code ?? String(err)
      }
      note(`Alice's link secret on Bob's leaf and values: ${code}`)
      check(code === 'witnessFailed', 'witness generation fails')
    })

    await scenario('S15b', "residual check (informational): a relay with the same revealed facts (degree only) passes, as REVOCATION.md section 8 says", async (note) => {
      need(revokedAt !== undefined, 'Alice revoked')
      aliceBorrow = async (proofRequest) => {
        const att = new DidCommAttachment({ id: 'relay', mimeType: 'application/json', data: new DidCommAttachmentData({ base64: JsonEncoder.toBase64(proofRequest) }) })
        const relayed = await kanonFormat.acceptRequest(bob.agent.context, { proofRecord: {} as DidCommProofExchangeRecord, requestAttachment: att, attachmentId: 'relay' })
        return relayed.attachment.getDataAsJson<AnonCredsProof>().requested_proof.self_attested_attrs.kanon_nonrev
      }
      try {
        const req = diplomaRequest(credDefIds.A as string, ['degree'])
        const o = await verifyCredo(credoVerifier, alice, req)
        note(`Credo: revoked Alice reveals only degree=BSc with Bob's relayed SNARK: verified=${String(o.verified)} ${o.reason.slice(0, 200)}`)
        return 'info'
      } finally {
        aliceBorrow = undefined
      }
    })

    await scenario('S16', "suspended school B: past credentials still pass VER-001 on both verifiers, and B can still revoke (D6, (e) SUSPENDED)", async (note) => {
      need(issued['B-bob']?.index !== undefined, 'B-bob active')
      await govern([setOrgStatusCall(g, orgUuid('B'), STATUS.SUSPENDED)], 'e2e: suspend school B')
      const req = diplomaRequest(credDefIds.B as string)
      expectOutcome(note, 'B-bob on ACA-Py while B is SUSPENDED', await verifyAcapy('verifier', bob, req), true)
      expectOutcome(note, 'B-bob on Credo while B is SUSPENDED', await verifyCredo(credoVerifier, bob, req), true)
      await revoke('B', issued['B-bob'].credExId)
      note('school B revoked B-bob while SUSPENDED: record revoked, revoke date on chain')
    })

    await scenario('S17', '(e) revoke while the org is ARCHIVED works, and ARCHIVED still counts for VER-001', async (note) => {
      need(issued['B-alice']?.index !== undefined, 'B-alice active')
      await govern([setOrgStatusCall(g, orgUuid('B'), STATUS.ARCHIVED)], 'e2e: archive school B')
      const req = diplomaRequest(credDefIds.B as string)
      expectOutcome(note, 'B-alice on Credo while B is ARCHIVED', await verifyCredo(credoVerifier, alice, req), true)
      await revoke('B', issued['B-alice'].credExId)
      note('school B revoked B-alice while ARCHIVED: record revoked, revoke date on chain')
    })

    await scenario('S18', 'holders never send a chain transaction', async (note) => {
      const holderUrls = ['/alice', '/bob', '/carol'].map((p) => `${PIN_PROXY}${p}`)
      const holderCalls = rpcCalls.filter((c) => holderUrls.includes(c.url))
      const writes = holderCalls.filter((c) => /^eth_(sendRawTransaction|sendTransaction|signTransaction)$/.test(c.method))
      note(`holder RPC calls: ${holderCalls.length}, writes: ${writes.length}`)
      need(holderCalls.length > 0, 'holder RPC traffic')
      check(writes.length === 0, 'reads only')
    })

    await scenario('S19', 'holder sync time with 10k leaves in the tree (REVOCATION.md section 11 step 6 metrics)', async (note) => {
      const target = Number(process.env.KANON_E2E_SYNC_LEAVES ?? 10_000)
      if (target === 0) throw new NotRun('KANON_E2E_SYNC_LEAVES=0')
      need(issued['A-bob']?.index !== undefined, 'A-bob active')
      const plugin = readFileSync(join(dirname(ENV as string), 'agents', 'school-a', 'plugin.yaml'), 'utf8')
      const key = /operator_key: "(0x[0-9a-f]{64})"/.exec(plugin)?.[1]
      need(key, 'school A operator key in the run directory')
      const writer = await KanonV2Client.connect({
        chainId: BigInt(dep.chainId),
        rpcUrls: [e.rpc],
        resolverRegistryAddress: dep.resolverRegistry,
        vdr: vdrName(),
        signer: new Wallet(key as string),
        orgUuid: orgUuid('A'),
      })
      try {
        const queue = new KanonRevocationIssuer(writer, credDefIds.A as string)
        const existing = (await writer.getRevocationRegistryState(credDefIds.A as string)).nextIndex
        const t = performance.now()
        const pending: Array<Promise<number>> = []
        for (let i = existing; i < target; i++) pending.push(queue.enqueue(BigInt(`0x${randomBytes(31).toString('hex')}`) + 1n))
        await queue.flush()
        await Promise.all(pending)
        const state = await writer.getRevocationRegistryState(credDefIds.A as string)
        note(`inserted ${pending.length} leaves in ${Math.round((performance.now() - t) / 1000)} s, nextIndex=${state.nextIndex}`)
        const times: number[] = []
        for (let i = 0; i < 5; i++) {
          const s = performance.now()
          const [st] = await bob.agent.modules.kanon.syncRevocation(issued['A-bob'].credentialId)
          times.push(Math.round(performance.now() - s))
          check(st?.state === 'active', 'A-bob still active')
        }
        metrics.syncMsAt10kLeaves = { leaves: state.nextIndex, runs: times }
        note(`holder sync at ${state.nextIndex} leaves: ${times.join(', ')} ms`)
        const req = diplomaRequest(credDefIds.A as string)
        expectOutcome(note, 'Bob (A) on Credo with the larger tree', await verifyCredo(credoVerifier, bob, req), true)
      } finally {
        writer.destroy()
      }
    })

    const dates = async (label: string): Promise<{ issuedAt: number; revokedAt?: number }> => {
      const c = issued[label]
      need(c?.index !== undefined, `${label} issued`)
      const [s] = await c.holder.agent.modules.kanon.syncRevocation(c.credentialId)
      check(s?.issuedAt !== undefined && s.syncError === undefined, `${label} synced with its dates`)
      return { issuedAt: s.issuedAt as number, revokedAt: s.revokedAt }
    }
    const revokedDates = async (): Promise<{ issuedAt: number; revokedAt: number }> => {
      need(revokedAt !== undefined, 'Alice revoked')
      const d = await dates('A-alice')
      check(d.revokedAt !== undefined && d.revokedAt > d.issuedAt + 1, 'a revoke date after the issue date')
      return d as { issuedAt: number; revokedAt: number }
    }
    const iso = (seconds: number): string => new Date(seconds * 1000).toISOString().replace('.000Z', 'Z')

    await scenario('S20', '(i) a revoked credential proves it was not revoked on an earlier date, on both verifiers', async (note) => {
      const d = await revokedDates()
      const onIssuer = await revocationState('A', issued['A-alice'].credExId)
      check(onIssuer.revoked_at === d.revokedAt, 'issuer and holder read the same revoke date')
      note(`A-alice issued ${iso(d.issuedAt)}, revoked ${iso(d.revokedAt)}`)
      const req = diplomaRequest(credDefIds.A as string)
      for (const asOf of [d.issuedAt, d.revokedAt - 1]) {
        for (const [name, verify] of datedVerifiers) {
          const o = await verify(alice, req, { asOf, answer: accept(alice) })
          expectOutcome(note, `revoked Alice as of ${iso(asOf)} on ${name}`, o, true)
          const wire = Buffer.from(o.nonRev as string, 'base64url').toString('utf8')
          check(!wire.includes(String(asOf)) && !wire.includes(String(d.revokedAt)), 'the holder value names no date')
          if (o.presExId === undefined) continue
          const shown = await presentationStatus(o.presExId)
          note(`ACA-Py shows: ${shown.status}`)
          check(shown.ok && shown.status === `no revocation recorded as of ${iso(asOf)}`, 'exact wording for a passed date')
        }
      }
    })

    await scenario('S21', '(j) auto accept never answers a dated request, the person does', async (note) => {
      const req = diplomaRequest(credDefIds.A as string)
      const asOf = (await dates('A-bob')).issuedAt + 1
      for (const [name, verify] of datedVerifiers) {
        const waits = async (proofId: string): Promise<void> => {
          const later = await verify(bob, req, {})
          const held = await bob.agent.didcomm.proofs.getById(proofId)
          note(`${name}: a later request for now was answered by auto accept (verified=${String(later.verified)}), the dated one is ${held.state}`)
          check(later.verified === true && held.state === DidCommProofState.RequestReceived, 'the dated request still waits')
          await accept(bob)(proofId)
        }
        expectOutcome(note, `Bob as of ${iso(asOf)} on ${name}, accepted by hand`, await verify(bob, req, { asOf, answer: waits }), true)
      }
    })

    await scenario('S22', '(k) the holder refuses a date after the revoke, a date before the issue, and now. A future date is refused when asked', async (note) => {
      const d = await revokedDates()
      const req = diplomaRequest(credDefIds.A as string)
      const aliceId = issued['A-alice'].credentialId
      const refusals: Array<[string, number, string, string[] | undefined]> = [
        ['the revoke second', d.revokedAt, 'credential_revoked', undefined],
        ['a minute after the revoke', d.revokedAt + 60, 'credential_revoked', undefined],
        ['the revoke second, share anyway', d.revokedAt, 'credential_revoked', [aliceId]],
        ['the second before the issue', d.issuedAt - 1, 'not_issued_yet', undefined],
      ]
      for (const [name, verify] of datedVerifiers) {
        for (const [what, asOf, code, share] of refusals) {
          const codes: string[] = []
          const o = await verify(alice, req, { asOf, answer: refusedThenDeclined(alice, codes, share) })
          expectOutcome(note, `${what} on ${name}, holder ${codes[0]}`, o, false, /abandoned/)
          check(codes[0] === code, `holder refuses with ${code}`)
        }
        expectOutcome(note, `now on ${name}, by default`, await verify(alice, req, {}), false, /abandoned: .*revoked/)
      }
      const future = Math.floor(Date.now() / 1000) + 3600
      const prepared = await acapy('verifier', 'POST', '/did-kanon/v2/proof-request/prepare', { proof_request: req, as_of: future })
      let code = 'none'
      try {
        credoVerifier.agent.modules.kanon.prepareProofRequest(req, { asOf: BigInt(future) })
      } catch (err) {
        code = (err as { code?: string }).code ?? String(err)
      }
      note(`a date in an hour: ACA-Py ${prepared.status}, Credo ${code}`)
      check(prepared.status >= 400 && prepared.status < 500 && code === 'as_of_in_future', 'a future date is refused by both verifiers')
    })

    let sharedRevoked: string | undefined
    await scenario('S23', '(l) the holder shares a revoked credential anyway: verified=false with kanon_revoked on both verifiers', async (note) => {
      await revokedDates()
      const req = diplomaRequest(credDefIds.A as string)
      aliceAsksPerson = true
      try {
        for (const [name, verify] of datedVerifiers) {
          const codes: string[] = []
          const refused = await verify(alice, req, { answer: refusedThenDeclined(alice, codes, []) })
          expectOutcome(note, `picked by hand without share anyway on ${name}, holder ${codes[0]}`, refused, false, /abandoned/)
          check(codes[0] === 'credential_revoked', 'picking the credential alone does not share it')

          const share = async (id: string): Promise<unknown> => accept(alice, await selectRevoked(alice, id, [issued['A-alice'].credentialId]))(id)
          const o = await verify(alice, req, { answer: share })
          expectOutcome(note, `share anyway on ${name}`, o, false, /kanon_revoked/)
          check(!/kanon_rev_/.test(o.reason) && o.revealedName === 'Alice', 'revoked is the only failure and the attributes came along')
          sharedRevoked = o.nonRev
          if (o.presExId === undefined) continue
          const shown = await presentationStatus(o.presExId)
          note(`ACA-Py shows: ${shown.status}, ok=${shown.ok}`)
          check(!shown.ok && shown.status === 'revoked', 'shown as revoked, never ok')
        }
      } finally {
        aliceAsksPerson = false
      }
    })

    await scenario('S24', '(m) a dated proof replayed for another date or for now fails on both verifiers, with the nonce held equal', async (note) => {
      const d = await revokedDates()
      const req = diplomaRequest(credDefIds.A as string)
      const asOf = d.revokedAt - 1
      const answer = accept(alice)
      for (const [name, verify] of datedVerifiers) {
        const nonce = BigInt(`0x${randomBytes(9).toString('hex')}`).toString()
        const original = await verify(alice, req, { asOf, nonce, answer })
        expectOutcome(note, `${name} original as of ${iso(asOf)}`, original, true)
        aliceBorrow = async () => original.nonRev as string
        try {
          expectOutcome(note, `${name} same value, same date`, await verify(alice, req, { asOf, nonce, answer }), true)
          expectOutcome(note, `${name} same value, one second earlier`, await verify(alice, req, { asOf: asOf - 1, nonce, answer }), false, /kanon_rev_invalid/)
          expectOutcome(note, `${name} same value, the revoke second`, await verify(alice, req, { asOf: d.revokedAt, nonce, answer }), false, /kanon_rev_invalid/)
          expectOutcome(note, `${name} same value, now`, await verify(alice, req, { nonce }), false, /kanon_rev_invalid/)
          if (sharedRevoked === undefined) continue
          aliceBorrow = async () => sharedRevoked as string
          expectOutcome(note, `${name} a revoked entry on a dated request`, await verify(alice, req, { asOf, nonce, answer }), false, /kanon_rev_missing/)
        } finally {
          aliceBorrow = undefined
        }
      }
    })

    const endBlock = await provider.getBlockNumber()
    const ifaces: Array<[string, Interface]> = [
      ['KanonRevocationRegistry', abiOf('registries', 'KanonRevocationRegistry')],
      ['KanonCredDefRegistry', abiOf('registries', 'KanonCredDefRegistry')],
      ['KanonDidRegistry', abiOf('registries', 'KanonDidRegistry')],
      ['KanonGovernor', abiOf('governance', 'KanonGovernor')],
    ]
    for (let b = startBlock; b <= endBlock; b++) {
      const block = (await provider.send('eth_getBlockByNumber', [`0x${b.toString(16)}`, true])) as { transactions: Array<{ hash: string; input: string }> }
      for (const tx of block.transactions) {
        const receipt = await provider.getTransactionReceipt(tx.hash)
        const selector = tx.input.slice(0, 10)
        const hit = ifaces.map(([n, i]) => [n, i.getFunction(selector)?.name] as const).find(([, fn]) => fn !== undefined)
        const key = hit === undefined ? `other ${selector}` : `${hit[0]}.${hit[1]}`
        ;(gasByCall[key] ??= []).push(Number(receipt?.gasUsed ?? 0))
      }
    }
    metrics.gasUsed = Object.fromEntries(Object.entries(gasByCall).map(([k, v]) => [k, { n: v.length, min: Math.min(...v), max: Math.max(...v) }]))
    if (nonRevCalls.length > 0) {
      const first = nonRevCalls[0]
      metrics.verifyNonRevocationEstimateGas = Number(BigInt(await provider.send('eth_estimateGas', [first.tx, first.block ?? 'latest'])))
      const verifyResult = await provider.send('eth_call', [first.tx, first.block ?? 'latest'])
      metrics.verifyNonRevocationEstimatedCallResult = abiOf('registries', 'KanonRevocationRegistry').decodeFunctionResult('verifyNonRevocation', verifyResult as string).toArray().map(String)
      metrics.verifyNonRevocationCalls = nonRevCalls.length
    }
    const sortedTimes = [...prover.times].sort((a, b) => a - b)
    metrics.proveMs = { median: Math.round(sortedTimes[Math.floor(sortedTimes.length / 2)] ?? 0), n: prover.times.length, min: Math.round(Math.min(...prover.times)), max: Math.round(Math.max(...prover.times)), mean: Math.round(prover.times.reduce((a, b) => a + b, 0) / Math.max(1, prover.times.length)) }
    const circuit = pinnedCircuit((JSON.parse(readFileSync(join(CIRCUIT_DIR, 'manifest.json'), 'utf8')) as { vkeyHash: string }).vkeyHash)
    metrics.artifactBytes = {
      zkey: statSync(join(CIRCUIT_DIR, circuit.files.zkey)).size,
      wasm: statSync(join(CIRCUIT_DIR, circuit.files.wasm)).size,
      vkeyJson: statSync(join(CIRCUIT_DIR, 'kanon_nonrev_v2_DEV.vkey.json')).size,
      witnessCalculatorDir: dirSize(join(CIRCUIT_DIR, 'kanon_nonrev_v2_js')),
    }
    metrics.kanonNonRevWireCharsSeen = kanonNonRevSeen.map((s) => s.length)
    metrics.blocks = { start: startBlock, end: endBlock }

    const out = join(dirname(ENV as string), 'report.json')
    writeFileSync(out, JSON.stringify({ results, metrics, webhooks: webhooks.filter((w) => w.topic.includes('kanon')) }, null, 2) + '\n')
    console.log(JSON.stringify(metrics, null, 2))
    console.log(results.map((r) => `${r.status.padEnd(7)} ${r.id} ${r.title}`).join('\n'))
    expect(results.filter((r) => r.status === 'fail').map((r) => r.id)).toEqual([])
  })
})

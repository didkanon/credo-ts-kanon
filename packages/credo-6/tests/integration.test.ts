// The native bindings register themselves into the CommonJS *-shared packages, and ESM importers see a snapshot of
// those exports, so they must load before Credo does.
import { anoncreds } from '@hyperledger/anoncreds-nodejs'
import { Store, askar } from '@openwallet-foundation/askar-nodejs'

import type {
  AnonCredsCredentialDefinition,
  AnonCredsHolderService,
  AnonCredsIssuerService,
  AnonCredsProof,
  AnonCredsProofRequest,
  AnonCredsSchema,
  AnonCredsSelectedCredentials,
} from '@credo-ts/anoncreds'
import type { DidCommProofExchangeRecord } from '@credo-ts/didcomm'
import type { KanonV2Client } from '@veridid/kanon-sdk/v2'

import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import {
  KanonRevocationIssuer,
  NOW,
  SnarkjsKanonProver,
  buildObjectId,
  buildOrgDid,
  createNonRevocationPresentation,
  decodeNonRevocationWire,
  encodeNonRevocationWire,
  issuerLeaf,
  loadKanonPoseidon,
  nodeFileLoader,
  pinnedCircuit,
  parseObjectId,
  splitLinkSecret,
  syncCredential,
  terminateSnarkjs,
  uuidV4,
} from '@veridid/kanon-sdk/v2'
import {
  AnonCredsDidCommProofFormatService,
  AnonCredsHolderServiceSymbol,
  AnonCredsIssuerServiceSymbol,
  AnonCredsLinkSecretRepository,
  AnonCredsModule,
  AnonCredsVerifierServiceSymbol,
} from '@credo-ts/anoncreds'
import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, DidsModule, JsonEncoder } from '@credo-ts/core'
import { DidCommAttachment, DidCommAttachmentData } from '@credo-ts/didcomm'
import { agentDependencies } from '@credo-ts/node'
import { Interface, JsonRpcProvider, Network, Wallet, encodeBase64, parseEther, toUtf8Bytes } from 'ethers'

import {
  STATUS,
  type VdrGovernance,
  approveDidCalls,
  govern,
  increaseTime,
  proposeAndExecute,
  registerGovernedSchemaCall,
  registerOrgCall,
  setDidStatusCall,
  setGrantCall,
  setOrgStatusCall,
  vdrGovernance,
} from '../../../../sdk/test/v2/governance'
import {
  KanonAnonCredsProofFormatService,
  KanonAnonCredsRegistry,
  KanonClientService,
  KanonDidRegistrar,
  KanonDidResolver,
  KanonModule,
  KanonWrappedAnonCredsHolderService,
  KanonWrappedAnonCredsVerifierService,
  OriginalAnonCredsHolderServiceSymbol,
  type KanonModuleConfigOptions,
  type KanonSelectedCredentials,
} from '../src'
import { findRevocationRecord } from '../src/revocation/records'

const DEPLOYMENT = process.env.KANON_V2_DEPLOYMENT
const RPC_URL = (process.env.KANON_V2_RPC_URL ?? 'http://127.0.0.1:8545').replace(/\/+$/, '')
const BUILD_DIR = fileURLToPath(new URL('../../../../contracts/build/circom/v2/', import.meta.url))
const HAVE_ARTIFACTS = existsSync(`${BUILD_DIR}manifest.json`)

interface Deployment {
  chainId: string
  resolverRegistry: string
  vdrs: Record<string, unknown>
}

function encode(raw: string): string {
  if (/^-?\d+$/.test(raw) && Math.abs(Number(raw)) <= 2 ** 31 - 1) return String(Number(raw))
  return BigInt(`0x${createHash('sha256').update(raw).digest('hex')}`).toString()
}

type TestAgent = Agent<{
  askar: AskarModule
  anoncreds: AnonCredsModule
  dids: DidsModule
  kanon: KanonModule
}>

function makeAgent(name: string, kanon: KanonModuleConfigOptions, logger?: ConsoleLogger): TestAgent {
  return new Agent({
    config: logger === undefined ? {} : { logger },
    dependencies: agentDependencies,
    modules: {
      askar: new AskarModule({
        askar,
        store: { id: `${name}-${uuidV4()}`, key: Store.generateRawKey(), keyDerivationMethod: 'raw', database: { type: 'sqlite', config: { inMemory: true } } },
      }),
      anoncreds: new AnonCredsModule({ anoncreds, registries: [new KanonAnonCredsRegistry()] }),
      dids: new DidsModule({ registrars: [new KanonDidRegistrar()], resolvers: [new KanonDidResolver()] }),
      kanon: new KanonModule(kanon),
    },
  })
}

interface RpcCall {
  url: string
  method: string
}

const proofRecord = { createdAt: new Date() } as DidCommProofExchangeRecord

function attachmentOf(data: unknown, id = 'att'): DidCommAttachment {
  return new DidCommAttachment({ id, mimeType: 'application/json', data: new DidCommAttachmentData({ base64: JsonEncoder.toBase64(data) }) })
}

function base64url(json: unknown): string {
  return encodeBase64(toUtf8Bytes(JSON.stringify(json))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

describe.skipIf(DEPLOYMENT === undefined || !HAVE_ARTIFACTS)('kanon v2 and KNR-2 against a local chain', () => {
  let provider: JsonRpcProvider
  let g: VdrGovernance
  let vdr: string
  let issuer: TestAgent
  let holderA: TestAgent
  let holderB: TestAgent
  let verifier: TestAgent
  let verifierLogger: ConsoleLogger
  let prover: SnarkjsKanonProver
  const rpcCalls: RpcCall[] = []
  const formats = new KanonAnonCredsProofFormatService()

  const orgUuid = uuidV4()
  const governedSchemaUuid = uuidV4()
  let did: string
  let governanceDid: string
  let governedSchemaId: string

  let schemaId: string
  let schema: AnonCredsSchema
  let credDefId: string
  let credDef2Id: string
  let credDef3Id: string
  let graceSeconds: number

  const credentials: Record<'A' | 'B' | 'A2' | 'A3' | 'A4' | 'A5', { holder: () => TestAgent; credentialId: string; index: number; values: Record<string, string>; credDefId: string }> =
    {} as never

  function holderUrl(agent: string): string {
    return `${RPC_URL}/${agent}`
  }

  async function mine(): Promise<void> {
    await provider.send('evm_mine', [])
  }

  function ver002Warnings(): string[] {
    return (verifierLogger.warn as unknown as ReturnType<typeof vi.fn>).mock.calls.map((c) => String(c[0]))
  }

  async function issuerClient(): Promise<KanonV2Client> {
    return issuer.dependencyManager.resolve(KanonClientService).writer()
  }

  beforeAll(async () => {
    const send = JsonRpcProvider.prototype.send
    vi.spyOn(JsonRpcProvider.prototype, 'send').mockImplementation(async function (this: JsonRpcProvider, method: string, params: unknown[] | Record<string, unknown>) {
      rpcCalls.push({ url: this._getConnection().url, method })
      return send.call(this, method, params)
    })

    const deployment = JSON.parse(readFileSync(DEPLOYMENT as string, 'utf8')) as Deployment
    vdr = Object.keys(deployment.vdrs)[0]
    const network = Network.from(Number(deployment.chainId))
    provider = new JsonRpcProvider(RPC_URL, network, { staticNetwork: network, cacheTimeout: -1 })
    const voters = await Promise.all([1, 2, 3].map(async (i) => provider.getSigner(i)))
    g = await vdrGovernance(provider as never, deployment.resolverRegistry, vdr, voters as never)

    const issuerKey = Wallet.createRandom()
    const funder = await provider.getSigner(0)
    await (await funder.sendTransaction({ to: issuerKey.address, value: parseEther('10') })).wait()

    const caps = { canRegisterDid: true, canCreateOwnSchemas: true, canIssue: true }
    await govern(
      g,
      [
        registerOrgCall(g, orgUuid, issuerKey.address, 'Credo v2 test org', caps),
        registerGovernedSchemaCall(g, governedSchemaUuid, 'StateDiploma', '1.0', ['name', 'degree']),
        setGrantCall(g, g.governanceOrgUuid, governedSchemaUuid, orgUuid, STATUS.APPROVED),
      ],
      `credo-6 integration ${orgUuid}`
    )

    did = buildOrgDid(vdr, orgUuid)
    governanceDid = buildOrgDid(vdr, g.governanceOrgUuid)
    governedSchemaId = buildObjectId(governanceDid, 'SCHEMA', governedSchemaUuid)

    const circuit = pinnedCircuit((JSON.parse(readFileSync(`${BUILD_DIR}manifest.json`, 'utf8')) as { vkeyHash: string }).vkeyHash)
    prover = new SnarkjsKanonProver({
      circuit,
      load: nodeFileLoader({ wasm: BUILD_DIR + circuit.files.wasm, zkey: BUILD_DIR + circuit.files.zkey }),
    })
    const base = { chainId: Number(deployment.chainId), resolverRegistryAddress: deployment.resolverRegistry, vdr }
    const holderRevocation = { prover, syncIntervalMs: 0 }
    verifierLogger = new ConsoleLogger()
    vi.spyOn(verifierLogger, 'warn')
    issuer = makeAgent('issuer', { ...base, rpcUrls: [holderUrl('issuer')], privateKey: issuerKey.privateKey, revocation: { syncIntervalMs: 0 } })
    holderA = makeAgent('holder-a', { ...base, rpcUrls: [holderUrl('holder-a')], revocation: holderRevocation })
    holderB = makeAgent('holder-b', { ...base, rpcUrls: [holderUrl('holder-b')], revocation: holderRevocation })
    verifier = makeAgent('verifier', { ...base, rpcUrls: [holderUrl('verifier')], revocation: { syncIntervalMs: 0 } }, verifierLogger)
    for (const a of [issuer, holderA, holderB, verifier]) await a.initialize()
    await holderA.modules.anoncreds.createLinkSecret({ setAsDefault: true })
    await holderB.modules.anoncreds.createLinkSecret({ setAsDefault: true })
  })

  afterAll(async () => {
    for (const a of [issuer, holderA, holderB, verifier]) await a?.shutdown()
    provider?.destroy()
    await terminateSnarkjs()
    vi.restoreAllMocks()
  })

  it('wraps the holder and verifier services', () => {
    for (const agent of [holderA, verifier]) {
      expect(agent.dependencyManager.resolve(AnonCredsVerifierServiceSymbol)).toBeInstanceOf(KanonWrappedAnonCredsVerifierService)
      expect(agent.dependencyManager.resolve(AnonCredsHolderServiceSymbol)).toBeInstanceOf(KanonWrappedAnonCredsHolderService)
    }
  })

  it('creates the org DID PENDING, refuses deactivate, and governance approves it (D1, D2)', async () => {
    const created = await issuer.dids.create({ method: 'kanon' })
    expect(created.didState).toEqual(expect.objectContaining({ state: 'finished', did }))
    expect(created.didRegistrationMetadata).toMatchObject({ didStatus: 'PENDING' })

    const pending = await verifier.dids.resolve(did)
    expect(pending.didResolutionMetadata.error).toBeUndefined()
    expect(pending.didDocument?.verificationMethod?.[0]).toMatchObject({ id: `${did}#key-1`, type: 'Ed25519VerificationKey2020', controller: did })
    expect(pending.didDocumentMetadata).toMatchObject({ deactivated: false, kanon: { vdr, vdrActive: true, didStatus: 'PENDING', orgStatus: 'APPROVED' } })

    const deactivate = await issuer.dids.deactivate({ did })
    expect(deactivate.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^not supported, DID status is changed by VDR governance/) })

    const pendingKey = pending.didDocument?.verificationMethod?.[0]?.publicKeyMultibase
    const rotated = await issuer.dids.update({ did, didDocument: pending.didDocument as NonNullable<typeof pending.didDocument> })
    expect(rotated.didState).toMatchObject({ state: 'finished', did })
    const afterPending = (await verifier.dids.resolve(did)).didDocument?.verificationMethod?.[0]?.publicKeyMultibase
    expect(afterPending).toBeDefined()
    expect(afterPending).not.toBe(pendingKey)

    await govern(g, approveDidCalls(g, [orgUuid]), `approve credo-6 DID ${orgUuid}`)
    expect((await verifier.dids.resolve(did)).didDocumentMetadata).toMatchObject({ kanon: { didStatus: 'APPROVED' } })
    const approved = await verifier.dids.resolve(did)
    expect((await issuer.dids.update({ did, didDocument: approved.didDocument as NonNullable<typeof approved.didDocument> })).didState).toMatchObject({ state: 'finished', did })
    expect((await verifier.dids.resolve(did)).didDocument?.verificationMethod?.[0]?.publicKeyMultibase).not.toBe(afterPending)

    expect((await verifier.dids.resolve(buildOrgDid(vdr, uuidV4()))).didResolutionMetadata.error).toBe('notFound')
    expect((await verifier.dids.resolve(`did:kanon:org:0x${'ab'.repeat(32)}`)).didResolutionMetadata.error).toBe('invalidDid')
  })

  it('shows alsoKnownAs from the chain, refuses it in update, and a key rotation keeps the list', async () => {
    type Doc = NonNullable<Awaited<ReturnType<typeof verifier.dids.resolve>>['didDocument']>
    const read = async (): Promise<Doc> => (await verifier.dids.resolve(did)).didDocument as Doc
    expect((await read()).toJSON()).not.toHaveProperty('alsoKnownAs')

    const alsoKnownAs = ['did:web:b.example', 'https://a.example/']
    const client = await issuerClient()
    await client.setAlsoKnownAs(orgUuid, alsoKnownAs)
    const didDocument = await read()
    expect(didDocument.toJSON()).toMatchObject({ alsoKnownAs })

    const key = didDocument.verificationMethod?.[0]?.publicKeyMultibase
    expect((await issuer.dids.update({ did, didDocument })).didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^unsupportedAlsoKnownAs: /) })
    expect((await read()).verificationMethod?.[0]?.publicKeyMultibase).toBe(key)

    didDocument.alsoKnownAs = undefined
    expect((await issuer.dids.update({ did, didDocument })).didState).toMatchObject({ state: 'finished', didDocument: { alsoKnownAs } })
    const rotated = await read()
    expect(rotated.alsoKnownAs).toEqual(alsoKnownAs)
    expect(rotated.verificationMethod?.[0]?.publicKeyMultibase).not.toBe(key)

    await client.setAlsoKnownAs(orgUuid, [])
    expect((await read()).toJSON()).not.toHaveProperty('alsoKnownAs')
  })

  it('refuses writes from a read-only agent', async () => {
    const r = await verifier.modules.anoncreds.registerSchema({ schema: { issuerId: did, name: 'x', version: '1', attrNames: ['a'] }, options: {} })
    expect(r.schemaState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^noSigner/) })
  })

  it('registers an org-owned schema and refuses a governed one', async () => {
    schema = { issuerId: did, name: 'Diploma', version: '1.0', attrNames: ['name', 'degree', 'age'] }
    const r = await issuer.modules.anoncreds.registerSchema({ schema, options: {} })
    expect(r.schemaState.state).toBe('finished')
    schemaId = r.schemaState.schemaId as string
    expect((await verifier.modules.anoncreds.getSchema(schemaId)).schema).toEqual(schema)

    const governed = await issuer.modules.anoncreds.registerSchema({
      schema: { issuerId: governanceDid, name: 'StateDiploma', version: '2.0', attrNames: ['name'] },
      options: {},
    })
    expect(governed.schemaState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^governedSchema/) })
  })

  it('registers a non-revocable cred def on the governed schema, with the did layer', async () => {
    const r = await issuer.modules.anoncreds.registerCredentialDefinition({
      credentialDefinition: { issuerId: did, schemaId: governedSchemaId, tag: 'state' },
      options: { supportRevocation: false },
    })
    expect(r.credentialDefinitionState.state).toBe('finished')
    const resolved = await verifier.modules.anoncreds.getCredentialDefinition(r.credentialDefinitionState.credentialDefinitionId as string)
    expect(resolved.credentialDefinitionMetadata).toMatchObject({
      kanon: { authorization: { schemaKind: 'GOVERNED', grant: 'APPROVED', did: 'APPROVED', authorized: true } },
    })
    expect((resolved.credentialDefinitionMetadata as { kanon: { revocation?: unknown } }).kanon.revocation).toBeUndefined()
  })

  it('refuses CL_ACCUM: supportRevocation and every rev reg def or status list call', async () => {
    const r = await issuer.modules.anoncreds.registerCredentialDefinition({
      credentialDefinition: { issuerId: did, schemaId, tag: 'accum' },
      options: { supportRevocation: true },
    })
    expect(r.credentialDefinitionState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^revocationKeyNotAllowed: .*kanon_revocable/) })
    const notSupported = { error: 'notSupported', message: 'not supported, did:kanon uses KANON_NONREV_V2' }
    const revRegId = buildObjectId(did, 'REV_REG_DEF', uuidV4())
    expect((await verifier.modules.anoncreds.getRevocationRegistryDefinition(revRegId)).resolutionMetadata).toMatchObject(notSupported)
    expect((await verifier.modules.anoncreds.getRevocationStatusList(revRegId, 1)).resolutionMetadata).toMatchObject(notSupported)
  })

  it('registers two KNR-2 revocable cred defs, each pointing to its own registry', async () => {
    const ids: string[] = []
    for (const tag of ['knr2', 'knr2-second']) {
      const r = await issuer.modules.anoncreds.registerCredentialDefinition({
        credentialDefinition: { issuerId: did, schemaId, tag },
        options: { supportRevocation: false, kanonRevocable: true },
      })
      expect(r.credentialDefinitionState.state).toBe('finished')
      const id = r.credentialDefinitionState.credentialDefinitionId as string
      const revRegDefId = r.registrationMetadata.revocationRegistryDefinitionId as string
      expect(parseObjectId(revRegDefId)).toMatchObject({ did, type: 'REV_REG_DEF' })
      const resolved = await verifier.modules.anoncreds.getCredentialDefinition(id)
      expect((resolved.credentialDefinition as AnonCredsCredentialDefinition).value.revocation).toBeUndefined()
      expect(resolved.credentialDefinitionMetadata).toMatchObject({
        kanon: { revocation: { revRegId: revRegDefId, type: 'KANON_NONREV_V2', depth: 24, circuit: 2 }, authorization: { authorized: true } },
      })
      graceSeconds = (resolved.credentialDefinitionMetadata as { kanon: { revocation: { graceSeconds: number } } }).kanon.revocation.graceSeconds
      ids.push(id)
    }
    ;[credDefId, credDef2Id] = ids
    expect(graceSeconds).toBe(60)
  })

  async function issue(name: keyof typeof credentials, holder: TestAgent, forCredDef: string, values: Record<string, string>): Promise<void> {
    const issuerService = issuer.dependencyManager.resolve<AnonCredsIssuerService>(AnonCredsIssuerServiceSymbol)
    const holderService = holder.dependencyManager.resolve<AnonCredsHolderService>(AnonCredsHolderServiceSymbol)
    const credentialDefinition = (await holder.modules.anoncreds.getCredentialDefinition(forCredDef)).credentialDefinition as AnonCredsCredentialDefinition
    const offer = await issuerService.createCredentialOffer(issuer.context, { credentialDefinitionId: forCredDef })
    const { credentialRequest, credentialRequestMetadata } = await holderService.createCredentialRequest(holder.context, {
      credentialOffer: offer,
      credentialDefinition,
    })
    expect(credentialRequest.entropy).toMatch(/^kanon:hc1:[0-9a-f]{64}$/)

    const credentialValues = Object.fromEntries(Object.entries(values).map(([k, v]) => [k, { raw: v, encoded: encode(v) }]))
    const { credential } = await issuerService.createCredential(issuer.context, { credentialOffer: offer, credentialRequest, credentialValues })
    const credentialId = await holderService.storeCredential(holder.context, {
      credential,
      credentialRequestMetadata,
      credentialDefinition,
      schema,
      credentialDefinitionId: forCredDef,
    })
    expect(await holder.modules.kanon.revocationStatus(credentialId)).toMatchObject({ state: 'activating' })

    const leaf = issuerLeaf(await loadKanonPoseidon(), {
      credDefId: forCredDef,
      attrNames: schema.attrNames,
      encodedValues: Object.fromEntries(Object.entries(credential.values).map(([k, v]) => [k, v.encoded])),
      entropy: credentialRequest.entropy,
    })
    if (leaf === null) throw new Error('the request carried no Kanon commitment')
    const queue = new KanonRevocationIssuer(await issuerClient(), forCredDef)
    const indexPromise = queue.enqueue(leaf)
    await queue.flush()
    const index = await indexPromise

    const [status] = await holder.modules.kanon.syncRevocation(credentialId)
    expect(status).toMatchObject({ state: 'active', leafIndex: index })
    credentials[name] = { holder: () => holder, credentialId, index, values, credDefId: forCredDef }
  }

  it('issues with the holder commitment as entropy, the issuer inserts one leaf each, and holders activate', async () => {
    await issue('A', holderA, credDefId, { name: 'Alice', degree: 'BSc', age: '25' })
    await issue('B', holderB, credDefId, { name: 'Bob', degree: 'BSc', age: '30' })
    await issue('A2', holderA, credDef2Id, { name: 'Alice', degree: 'MSc', age: '25' })
    expect([credentials.A.index, credentials.B.index, credentials.A2.index]).toEqual([0, 1, 0])
  })

  it('F9: one presentation proves credentials whose trees are on two circuits, and VER-002 checks each entry', async () => {
    const deployment = JSON.parse(readFileSync(DEPLOYMENT as string, 'utf8')) as Deployment & { nrVerifier: string; kanon: { governor: string } }
    const client = await issuerClient()
    let next = 2
    while (await client.getRevocationVerifier(next).then(() => true, () => false)) next++
    const rev = new Interface(['function setVerifier(uint32 circuit, address verifier)', 'function setActiveCircuit(uint32 circuit)'])
    const kanonVoters = await Promise.all([1, 2].map(async (i) => provider.getSigner(i)))
    const config = async (calls: string[], label: string): Promise<void> => {
      await proposeAndExecute(provider as never, deployment.kanon.governor, calls.map(() => g.revocationRegistry), calls.map(() => 0n), calls, `${label} ${uuidV4()}`, kanonVoters as never)
    }
    await config([rev.encodeFunctionData('setVerifier', [next, deployment.nrVerifier]), rev.encodeFunctionData('setActiveCircuit', [next])], 'credo-6 F9 rotate')
    try {
      const r = await issuer.modules.anoncreds.registerCredentialDefinition({
        credentialDefinition: { issuerId: did, schemaId, tag: 'knr2-next-circuit' },
        options: { supportRevocation: false, kanonRevocable: true },
      })
      credDef3Id = r.credentialDefinitionState.credentialDefinitionId as string
      await issue('A3', holderA, credDef3Id, { name: 'Alice', degree: 'PhD', age: '25' })
    } finally {
      await config([rev.encodeFunctionData('setActiveCircuit', [2])], 'credo-6 F9 restore')
    }
    const reader = await holderA.dependencyManager.resolve(KanonClientService).client()
    expect((await reader.getRevocationRegistryState(credDef2Id)).circuit).toBe(2)
    expect((await reader.getRevocationRegistryState(credDef3Id)).circuit).toBe(next)

    const req = await request(formats, {
      name: 'two circuits',
      version: '1.0',
      requested_attributes: {
        masters: { name: 'degree', restrictions: [{ cred_def_id: credDef2Id }] },
        doctorate: { name: 'degree', restrictions: [{ cred_def_id: credDef3Id }] },
      },
      requested_predicates: {},
    })
    const presentation = await present(holderA, req)
    const wire = decodeNonRevocationWire(proofOf(presentation).requested_proof.self_attested_attrs.kanon_nonrev)
    expect(wire.entries.map((e) => e.credDefId).sort()).toEqual([credDef2Id, credDef3Id].sort())
    expect(await verify(req, presentation)).toBe(true)

    const [revoked] = await new KanonRevocationIssuer(await issuerClient(), credDef3Id).revoke([credentials.A3.index])
    expect(revoked.changed).toBe(1)
    await increaseTime(provider as never, graceSeconds + 1)
    const stale = await lastVerifierWarning(() => verify(req, presentation))
    expect(stale.ok).toBe(false)
    expect(stale.warning).toContain(`VER-002 failed: kanon_rev_stale::${credDef3Id}`)
  })

  it('F56: a holder proposal the verifier accepts carries kanon_nonrev, auto-responds and verifies', async () => {
    const { attachment: proposal } = await formats.createProposal(holderA.context, {
      proofRecord,
      proofFormats: { anoncreds: { attributes: [{ name: 'degree', credentialDefinitionId: credDef2Id }], predicates: [] } },
    })
    await formats.processProposal(verifier.context, { proofRecord, attachment: proposal })
    const { attachment: req } = await formats.acceptProposal(verifier.context, { proofRecord, proposalAttachment: proposal, attachmentId: 'req' })
    expect(req.getDataAsJson<AnonCredsProofRequest>().requested_attributes.kanon_nonrev).toEqual({ name: 'kanon_nonrev' })
    expect(await formats.shouldAutoRespondToRequest(holderA.context, { proofRecord, proposalAttachment: proposal, requestAttachment: req })).toBe(true)
    expect(await verify(req, await present(holderA, req))).toBe(true)
  })

  const diplomaRequest = (forCredDef: string): NonNullable<Parameters<KanonAnonCredsProofFormatService['createRequest']>[1]['proofFormats']['anoncreds']> => ({
    name: 'diploma check',
    version: '1.0',
    requested_attributes: { name: { name: 'name', restrictions: [{ cred_def_id: forCredDef }] }, degree: { name: 'degree', restrictions: [{ cred_def_id: forCredDef }] } },
    requested_predicates: { adult: { name: 'age', p_type: '>=', p_value: 18, restrictions: [{ cred_def_id: forCredDef }] } },
  })

  async function request(service: AnonCredsDidCommProofFormatService, anoncreds: ReturnType<typeof diplomaRequest>): Promise<DidCommAttachment> {
    return (await service.createRequest(verifier.context, { proofRecord, proofFormats: { anoncreds } })).attachment
  }

  async function present(holder: TestAgent, requestAttachment: DidCommAttachment): Promise<DidCommAttachment> {
    return (await formats.acceptRequest(holder.context, { proofRecord, requestAttachment, attachmentId: 'pres' })).attachment
  }

  async function verify(requestAttachment: DidCommAttachment, presentation: DidCommAttachment): Promise<boolean> {
    await mine()
    return formats.processPresentation(verifier.context, { proofRecord, requestAttachment, attachment: presentation })
  }

  async function lastVerifierWarning(fn: () => Promise<boolean>): Promise<{ ok: boolean; warning: string | undefined }> {
    const before = ver002Warnings().length
    const ok = await fn()
    return { ok, warning: ver002Warnings().slice(before).at(-1) }
  }

  function proofOf(a: DidCommAttachment): AnonCredsProof {
    return a.getDataAsJson<AnonCredsProof>()
  }

  function withNonRev(a: DidCommAttachment, value: string): DidCommAttachment {
    const proof = proofOf(a)
    proof.requested_proof.self_attested_attrs = { ...proof.requested_proof.self_attested_attrs, kanon_nonrev: value }
    return attachmentOf(proof, a.id)
  }

  let bStaleRequest: DidCommAttachment
  let bStalePresentation: DidCommAttachment

  it('auto-selects with kanon_nonrev in the request, proves, and the verifier accepts (VER-001 and VER-002)', async () => {
    const req = await request(formats, diplomaRequest(credDefId))
    expect(req.getDataAsJson<AnonCredsProofRequest>().requested_attributes.kanon_nonrev).toEqual({ name: 'kanon_nonrev' })

    const selected = (await formats.selectCredentialsForRequest(holderA.context, { proofRecord, requestAttachment: req })) as AnonCredsSelectedCredentials
    expect(Object.keys(selected.attributes).sort()).toEqual(['degree', 'name'])
    expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: 'pending' })

    const presentation = await present(holderA, req)
    const wire = decodeNonRevocationWire(proofOf(presentation).requested_proof.self_attested_attrs.kanon_nonrev)
    expect(wire.entries).toHaveLength(1)
    expect(wire.entries[0]).toMatchObject({ credDefId, referents: ['adult', 'degree', 'name'] })
    expect(await verify(req, presentation)).toBe(true)

    bStaleRequest = req
    bStalePresentation = await present(holderB, req)
    expect(await verify(req, bStalePresentation)).toBe(true)
  })

  it('one presentation of two revocable credentials shares one tag, and dropping an entry is kanon_rev_missing', async () => {
    const req = await request(formats, {
      name: 'two credentials',
      version: '1.0',
      requested_attributes: {
        name: { name: 'name', restrictions: [{ cred_def_id: credDefId }] },
        masters: { name: 'degree', restrictions: [{ cred_def_id: credDef2Id }] },
      },
      requested_predicates: {},
    })
    const presentation = await present(holderA, req)
    expect(await verify(req, presentation)).toBe(true)

    const wire = decodeNonRevocationWire(proofOf(presentation).requested_proof.self_attested_attrs.kanon_nonrev)
    expect(wire.entries.map((e) => e.credDefId).sort()).toEqual([credDefId, credDef2Id].sort())
    const dropped = encodeNonRevocationWire({ ...wire, entries: [wire.entries[0]] })
    const r = await lastVerifierWarning(() => verify(req, withNonRev(presentation, dropped)))
    expect(r.ok).toBe(false)
    expect(r.warning).toMatch(/VER-002 failed: kanon_rev_missing::/)

    const mixed = base64url({ ...wire, entries: [wire.entries[0], { ...wire.entries[1], presentationTag: '1' }] })
    const m = await lastVerifierWarning(() => verify(req, withNonRev(presentation, mixed)))
    expect(m.ok).toBe(false)
    expect(m.warning).toMatch(/VER-002 failed: kanon_rev_binding::/)
  })

  it('opt-in check: a request without kanon_nonrev and a presentation without a KNR-2 value are rejected', async () => {
    const stockRequest = await request(new AnonCredsDidCommProofFormatService(), diplomaRequest(credDefId))
    expect(stockRequest.getDataAsJson<AnonCredsProofRequest>().requested_attributes.kanon_nonrev).toBeUndefined()
    const clOnly = await present(holderA, stockRequest)
    expect(proofOf(clOnly).requested_proof.self_attested_attrs.kanon_nonrev).toBeUndefined()
    const noReferent = await lastVerifierWarning(() => verify(stockRequest, clOnly))
    expect(noReferent.ok).toBe(false)
    expect(noReferent.warning).toMatch(/VER-002 failed: kanon_rev_missing::.*no kanon_nonrev value/)

    const req = await request(formats, diplomaRequest(credDefId))
    const original = holderA.dependencyManager.resolve<AnonCredsHolderService>(OriginalAnonCredsHolderServiceSymbol)
    const selected = (await formats.selectCredentialsForRequest(holderA.context, { proofRecord, requestAttachment: req })) as AnonCredsSelectedCredentials
    const credentialDefinition = (await holderA.modules.anoncreds.getCredentialDefinition(credDefId)).credentialDefinition as AnonCredsCredentialDefinition
    const pendingProof = await original.createProof(holderA.context, {
      proofRequest: req.getDataAsJson<AnonCredsProofRequest>(),
      selectedCredentials: selected,
      schemas: { [schemaId]: schema },
      credentialDefinitions: { [credDefId]: credentialDefinition },
      revocationRegistries: {},
    })
    expect(pendingProof.requested_proof.self_attested_attrs.kanon_nonrev).toBe('pending')
    const noValue = await lastVerifierWarning(() => verify(req, attachmentOf(pendingProof)))
    expect(noValue.ok).toBe(false)
    expect(noValue.warning).toMatch(/VER-002 failed: kanon_rev_missing::/)
  })

  it("binding: B's real SNARK on A's CL proof with different revealed values is kanon_rev_invalid", async () => {
    const req = await request(formats, diplomaRequest(credDefId))
    const a = await present(holderA, req)
    const b = await present(holderB, req)
    expect(await verify(req, a)).toBe(true)
    const borrowed = proofOf(b).requested_proof.self_attested_attrs.kanon_nonrev
    const r = await lastVerifierWarning(() => verify(req, withNonRev(a, borrowed)))
    expect(r.ok).toBe(false)
    expect(r.warning).toMatch(/VER-002 failed: kanon_rev_invalid::.*PROOF_INVALID/)
  })

  it('revoke A: A can no longer prove, B stays OK, and a pre-revoke proof dies after grace (stale root)', async () => {
    const queue = new KanonRevocationIssuer(await issuerClient(), credDefId)
    const [result] = await queue.revoke([credentials.A.index])
    expect(result.changed).toBe(1)

    expect(await verify(bStaleRequest, bStalePresentation)).toBe(true)
    expect((await holderA.modules.kanon.syncRevocation(credentials.A.credentialId))[0]).toMatchObject({ state: 'revoked' })
    await expect(present(holderA, await request(formats, diplomaRequest(credDefId)))).rejects.toMatchObject({ code: 'credential_revoked' })

    await increaseTime(provider as never, graceSeconds + 1)
    const stale = await lastVerifierWarning(() => verify(bStaleRequest, bStalePresentation))
    expect(stale.ok).toBe(false)
    expect(stale.warning).toMatch(/VER-002 failed: kanon_rev_stale::/)

    const fresh = await request(formats, diplomaRequest(credDefId))
    expect(await verify(fresh, await present(holderB, fresh))).toBe(true)
  })

  it("binding attack: revoked A cannot build a SNARK from B's values, and A's CL proof with B's old SNARK is rejected", async () => {
    const client = await holderA.dependencyManager.resolve(KanonClientService).client()
    const record = await findRevocationRecord(holderA.context, { credentialId: credentials.A.credentialId })
    const linkSecret = await holderA.dependencyManager.resolve(AnonCredsLinkSecretRepository).getByLinkSecretId(holderA.context, record?.content.linkSecretId as string)
    const bValues = Object.fromEntries(Object.entries(credentials.B.values).map(([k, v]) => [k, encode(v)]))
    const chunkLeaf = (await client.getRevocationChunk(credDefId, 0)).leaves[credentials.B.index]
    const synced = await syncCredential(client, await loadKanonPoseidon(), { credDefId, leafIndex: credentials.B.index, leaf: chunkLeaf })
    await expect(
      createNonRevocationPresentation(
        prover,
        await loadKanonPoseidon(),
        {
          nonce: '12345',
          asOf: NOW,
          credentials: [
            {
              credDefId,
              attrNames: schema.attrNames,
              encodedValues: bValues,
              secret: { ...splitLinkSecret(linkSecret.value as string), blind: BigInt(record?.content.blind as string) },
              leafIndex: credentials.B.index,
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
        }
      )
    ).rejects.toMatchObject({ code: 'witnessFailed' })

    const sameFacts = await request(formats, {
      name: 'degree only',
      version: '1.0',
      requested_attributes: { degree: { name: 'degree', restrictions: [{ cred_def_id: credDefId }] } },
      requested_predicates: { adult: { name: 'age', p_type: '>=', p_value: 18, restrictions: [{ cred_def_id: credDefId }] } },
    })
    const bOld = proofOf(await present(holderB, sameFacts)).requested_proof.self_attested_attrs.kanon_nonrev
    const next = await request(formats, {
      name: 'degree only',
      version: '1.0',
      requested_attributes: { degree: { name: 'degree', restrictions: [{ cred_def_id: credDefId }] } },
      requested_predicates: { adult: { name: 'age', p_type: '>=', p_value: 18, restrictions: [{ cred_def_id: credDefId }] } },
    })
    const original = holderA.dependencyManager.resolve<AnonCredsHolderService>(OriginalAnonCredsHolderServiceSymbol)
    const selected = (await formats.selectCredentialsForRequest(holderA.context, {
      proofRecord,
      requestAttachment: next,
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })) as AnonCredsSelectedCredentials
    expect(selected.attributes.degree).toMatchObject({ credentialId: credentials.A.credentialId, revoked: true })
    const credentialDefinition = (await holderA.modules.anoncreds.getCredentialDefinition(credDefId)).credentialDefinition as AnonCredsCredentialDefinition
    const aClProof = await original.createProof(holderA.context, {
      proofRequest: next.getDataAsJson<AnonCredsProofRequest>(),
      selectedCredentials: { ...selected, selfAttestedAttributes: { kanon_nonrev: bOld } },
      schemas: { [schemaId]: schema },
      credentialDefinitions: { [credDefId]: credentialDefinition },
      revocationRegistries: {},
    })
    const r = await lastVerifierWarning(() => verify(next, attachmentOf(aClProof)))
    expect(r.ok).toBe(false)
    expect(r.warning).toMatch(/VER-002 failed: kanon_rev_invalid::/)
  })

  it('auto-selection skips a newer revoked credential of the same cred def and presents the older live one', async () => {
    await issue('A4', holderA, credDefId, { name: 'Alice', degree: 'BA', age: '26' })
    await issue('A5', holderA, credDefId, { name: 'Alice', degree: 'MA', age: '27' })
    const [revoked] = await new KanonRevocationIssuer(await issuerClient(), credDefId).revoke([credentials.A5.index])
    expect(revoked.changed).toBe(1)
    expect((await holderA.modules.kanon.syncRevocation(credentials.A5.credentialId))[0]).toMatchObject({ state: 'revoked' })

    const req = await request(formats, diplomaRequest(credDefId))
    const all = await formats.getCredentialsForRequest(holderA.context, {
      proofRecord,
      requestAttachment: req,
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    expect(all.attributes.name.map((m) => [m.credentialId, m.revoked])).toEqual([
      [credentials.A4.credentialId, false],
      [credentials.A5.credentialId, true],
      [credentials.A.credentialId, true],
    ])
    const selected = (await formats.selectCredentialsForRequest(holderA.context, { proofRecord, requestAttachment: req })) as AnonCredsSelectedCredentials
    expect(Object.values(selected.attributes).map((m) => m.credentialId)).toEqual([credentials.A4.credentialId, credentials.A4.credentialId])
    expect(selected.predicates.adult.credentialId).toBe(credentials.A4.credentialId)

    const presentation = await present(holderA, req)
    expect(proofOf(presentation).requested_proof.revealed_attrs.degree.raw).toBe('BA')
    expect(await verify(req, presentation)).toBe(true)
  })

  describe('a request about a past date', () => {
    let issuedAt: number
    let revokedAt: number

    beforeAll(async () => {
      const [status] = await holderA.modules.kanon.syncRevocation(credentials.A.credentialId)
      issuedAt = status.issuedAt as number
      revokedAt = status.revokedAt as number
    })

    // The local chain runs ahead of the wall clock after governance, so the verifier's clock follows `clock` here.
    async function dated(asOf: number, clock = asOf + 1): Promise<DidCommAttachment> {
      const now = vi.spyOn(Date, 'now').mockReturnValue(clock * 1000)
      try {
        return await request(formats, verifier.modules.kanon.prepareProofRequest(diplomaRequest(credDefId), { asOf: BigInt(asOf) }))
      } finally {
        now.mockRestore()
      }
    }

    it('a credential revoked since then proves the date, first and last second, and the verifier accepts', async () => {
      for (const asOf of [issuedAt, revokedAt - 1]) {
        const req = await dated(asOf)
        const selected = (await formats.selectCredentialsForRequest(holderA.context, { proofRecord, requestAttachment: req })) as AnonCredsSelectedCredentials
        expect(selected.attributes.name).toMatchObject({ credentialId: credentials.A.credentialId, revoked: true })
        expect(await verify(req, await present(holderA, req))).toBe(true)
      }
    })

    it('a live credential proves the date too, and the same value fails for another date and for now', async () => {
      const req = await dated(revokedAt - 1)
      const presentation = await present(holderB, req)
      expect(await verify(req, presentation)).toBe(true)
      for (const name of [`kanon_nonrev_at:${revokedAt}`, 'kanon_nonrev']) {
        const other = req.getDataAsJson<AnonCredsProofRequest>()
        other.requested_attributes = { ...other.requested_attributes, kanon_nonrev: { name } }
        const r = await lastVerifierWarning(() => verify(attachmentOf(other), presentation))
        expect(r.ok).toBe(false)
        expect(r.warning).toMatch(/VER-002 failed: kanon_rev_invalid::.*PROOF_INVALID/)
      }
    })

    it('refuses at the revoke second, before the issue second and after the synced block', async () => {
      await expect(present(holderA, await dated(revokedAt))).rejects.toMatchObject({ code: 'credential_revoked' })
      await expect(present(holderA, await dated(issuedAt - 1))).rejects.toMatchObject({ code: 'not_issued_yet' })
      const ahead = (await (await issuerClient()).getLatestBlock()).timestamp + 1000
      await expect(present(holderB, await dated(ahead))).rejects.toMatchObject({ code: 'as_of_in_future' })
    })
  })

  it('a revoked credential is shared only when the person names it, and the verifier says kanon_revoked', async () => {
    const req = await request(formats, diplomaRequest(credDefId))
    const all = await formats.getCredentialsForRequest(holderA.context, {
      proofRecord,
      requestAttachment: req,
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    const { credentialId } = credentials.A
    const pick = <T extends { credentialId: string }>(matches: T[]): T => matches.find((m) => m.credentialId === credentialId) as T
    const selected: KanonSelectedCredentials = {
      attributes: { name: pick(all.attributes.name), degree: pick(all.attributes.degree) },
      predicates: { adult: pick(all.predicates.adult) },
      selfAttestedAttributes: {},
    }
    const accept = async (anoncreds: KanonSelectedCredentials): Promise<DidCommAttachment> =>
      (await formats.acceptRequest(holderA.context, { proofRecord, requestAttachment: req, attachmentId: 'pres', proofFormats: { anoncreds } })).attachment
    await expect(accept(selected)).rejects.toMatchObject({ code: 'credential_revoked' })

    const presentation = await accept({ ...selected, shareRevoked: [credentialId] })
    expect(proofOf(presentation).requested_proof.revealed_attrs.name.raw).toBe('Alice')
    const r = await lastVerifierWarning(() => verify(req, presentation))
    expect(r.ok).toBe(false)
    expect(r.warning).toContain(`VER-002 failed: kanon_revoked::${credDefId}`)
  })

  it('VER-001 reads the did layer: a credential issued before governance suspends the issuer DID still verifies (D3)', async () => {
    const req = await request(formats, diplomaRequest(credDefId))
    const presentation = await present(holderB, req)
    expect(await verify(req, presentation)).toBe(true)

    await govern(g, [setDidStatusCall(g, orgUuid, STATUS.SUSPENDED)], `suspend credo-6 DID ${orgUuid}`)
    const cd = await verifier.modules.anoncreds.getCredentialDefinition(credDefId)
    expect(cd.credentialDefinitionMetadata).toMatchObject({ kanon: { authorization: { did: 'SUSPENDED', authorized: true } } })
    expect(await verify(req, presentation)).toBe(true)

    await govern(g, [setDidStatusCall(g, orgUuid, STATUS.APPROVED)], `restore credo-6 DID ${orgUuid}`)
    expect(await verify(req, presentation)).toBe(true)
  })

  it('the suspended issuer org still revokes B, and VER-001 keeps its past credentials valid (D6)', async () => {
    await govern(g, [setOrgStatusCall(g, orgUuid, STATUS.SUSPENDED)], `suspend credo-6 org ${orgUuid}`)
    const req = await request(formats, diplomaRequest(credDefId))
    const presentation = await present(holderB, req)
    expect(await verify(req, presentation)).toBe(true)

    const [result] = await new KanonRevocationIssuer(await issuerClient(), credDefId).revoke([credentials.B.index])
    expect(result.changed).toBe(1)
    expect((await holderB.modules.kanon.syncRevocation(credentials.B.credentialId))[0]).toMatchObject({ state: 'revoked' })
  })

  it('holders only read the chain: no eth_sendRawTransaction or eth_sendTransaction from a holder', () => {
    const holderCalls = rpcCalls.filter((c) => c.url === holderUrl('holder-a') || c.url === holderUrl('holder-b'))
    expect(holderCalls.filter((c) => c.method === 'eth_call').length).toBeGreaterThan(10)
    expect(holderCalls.filter((c) => /^eth_(sendRawTransaction|sendTransaction|signTransaction)$/.test(c.method))).toEqual([])
    expect(rpcCalls.some((c) => c.url === holderUrl('issuer') && c.method === 'eth_sendRawTransaction')).toBe(true)
  })
})

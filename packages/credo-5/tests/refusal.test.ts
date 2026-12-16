import { anoncreds } from '@hyperledger/anoncreds-nodejs'
import { ariesAskar } from '@hyperledger/aries-askar-nodejs'
import { Store } from '@hyperledger/aries-askar-shared'

import { createServer } from 'node:net'

import type { ProofExchangeRecord } from '@credo-ts/core'

import { uuidV4 } from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsHolderServiceSymbol, AnonCredsModule, AnonCredsProofFormatService } from '@credo-ts/anoncreds'
import { AskarModule } from '@credo-ts/askar'
import {
  Agent,
  AutoAcceptProof,
  ConnectionsModule,
  ConsoleLogger,
  HttpOutboundTransport,
  KeyDerivationMethod,
  LogLevel,
  ProofState,
  ProofsModule,
  V2ProofProtocol,
} from '@credo-ts/core'
import { HttpInboundTransport, agentDependencies } from '@credo-ts/node'

import { KanonAnonCredsProofFormatService, KanonAnonCredsRegistry, KanonModule } from '../src'
import { KANON_REVOCATION_RECORD_VERSION, saveRevocationRecord } from '../src/revocation/records'
import { BASE_OPTIONS, CRED_DEF_ID } from './helpers'

type RefusalAgent = Agent<{
  askar: AskarModule
  anoncreds: AnonCredsModule
  kanon: KanonModule
  connections: ConnectionsModule
  proofs: ProofsModule<V2ProofProtocol<KanonAnonCredsProofFormatService[]>[]>
}>

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const server = createServer().listen(0, '127.0.0.1', () => {
      const { port } = server.address() as { port: number }
      server.close(() => resolve(port))
    })
  })
}

async function until(check: () => Promise<boolean>): Promise<void> {
  const deadline = Date.now() + 10_000
  while (!(await check())) {
    if (Date.now() > deadline) throw new Error('timed out after 10 s')
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
}

async function startAgent(name: string): Promise<RefusalAgent> {
  const port = await freePort()
  const agent = new Agent({
    config: {
      label: name,
      logger: new ConsoleLogger(LogLevel.off),
      endpoints: [`http://127.0.0.1:${port}`],
      walletConfig: { id: `${name}-${uuidV4()}`, key: Store.generateRawKey(), keyDerivationMethod: KeyDerivationMethod.Raw, storage: { type: 'sqlite', config: { inMemory: true } } },
    },
    dependencies: agentDependencies,
    modules: {
      askar: new AskarModule({ ariesAskar }),
      anoncreds: new AnonCredsModule({ anoncreds, registries: [new KanonAnonCredsRegistry()] }),
      kanon: new KanonModule({ ...BASE_OPTIONS, revocation: { syncIntervalMs: 0 } }),
      connections: new ConnectionsModule({ autoAcceptConnections: true }),
      proofs: new ProofsModule({
        autoAcceptProofs: AutoAcceptProof.Always,
        proofProtocols: [new V2ProofProtocol({ proofFormats: [new KanonAnonCredsProofFormatService()] })],
      }),
    },
  })
  agent.registerInboundTransport(new HttpInboundTransport({ port }))
  agent.registerOutboundTransport(new HttpOutboundTransport())
  await agent.initialize()
  return agent
}

describe('a holder that accepts every proof request', () => {
  let holder: RefusalAgent
  let verifier: RefusalAgent
  let connectionId: string

  beforeAll(async () => {
    holder = await startAgent('holder')
    verifier = await startAgent('verifier')
    const credentialInfo = { credentialId: 'cred-1', attributes: { name: 'Alice' }, credentialDefinitionId: CRED_DEF_ID, schemaId: 's', methodName: 'kanon', linkSecretId: 'ls', revocationRegistryId: null, credentialRevocationId: null, createdAt: new Date(0), updatedAt: new Date(0) }
    holder.dependencyManager.registerInstance(AnonCredsHolderServiceSymbol, { getCredentialsForProofRequest: async () => [{ credentialInfo }] })
    await saveRevocationRecord(holder.context, { version: KANON_REVOCATION_RECORD_VERSION, credDefId: CRED_DEF_ID, linkSecretId: 'ls', blind: '1', commitment: '2', requestNonce: 'cred-1', startBlock: 100, state: 'revoked', credentialId: 'cred-1', leaf: '777', issuedAt: 1_700_000_000, revokedAt: 1_700_000_500 })
    const oob = await verifier.oob.createInvitation({ autoAcceptConnection: true })
    await holder.oob.receiveInvitation(oob.outOfBandInvitation, { label: 'holder', autoAcceptConnection: true, autoAcceptInvitation: true })
    await until(async () => (await verifier.connections.findAllByOutOfBandId(oob.id)).some((c) => c.isReady))
    ;[{ id: connectionId }] = await verifier.connections.findAllByOutOfBandId(oob.id)
  })

  afterAll(async () => {
    await holder.shutdown()
    await verifier.shutdown()
  })

  async function ask(kanonNonRev: { name: string }): Promise<{ id: string; threadId: string }> {
    return verifier.proofs.requestProof({
      connectionId,
      protocolVersion: 'v2',
      proofFormats: {
        anoncreds: {
          name: 'p',
          version: '1',
          requested_attributes: { name: { name: 'name', restrictions: [{ cred_def_id: CRED_DEF_ID }] }, kanon_nonrev: kanonNonRev },
        },
      },
    })
  }

  it('refuses a revoked credential over the connection, and both exchanges end abandoned', async () => {
    const request = await ask({ name: 'kanon_nonrev' })
    await until(async () => (await verifier.proofs.getById(request.id)).state === ProofState.Abandoned)
    expect(await verifier.proofs.getById(request.id)).toMatchObject({ errorMessage: 'abandoned: the credential for this proof request is revoked' })
    expect(await holder.proofs.findAllByQuery({ threadId: request.threadId })).toMatchObject([
      { state: ProofState.Abandoned, errorMessage: 'credential_revoked: every credential that matches name is revoked' },
    ])
  })

  it('leaves a request about a past date for the person, and selects the credential that was live then', async () => {
    const request = await ask({ name: 'kanon_nonrev_at:1700000499' })
    const received = async (): Promise<ProofExchangeRecord[]> => holder.proofs.findAllByQuery({ threadId: request.threadId })
    await until(async () => (await received()).length === 1)
    const [record] = await received()
    const { proofFormats } = await holder.proofs.selectCredentialsForRequest({ proofRecordId: record.id })
    expect(proofFormats.anoncreds?.attributes.name).toMatchObject({ credentialId: 'cred-1', revoked: true })
    expect((await received())[0]).toMatchObject({ state: ProofState.RequestReceived, autoAcceptProof: AutoAcceptProof.Never })
    expect(await verifier.proofs.getById(request.id)).toMatchObject({ state: ProofState.RequestSent })
  })

  it('answers a malformed request with a problem report and keeps no exchange', async () => {
    const createRequest = vi.spyOn(KanonAnonCredsProofFormatService.prototype, 'createRequest').mockImplementation(AnonCredsProofFormatService.prototype.createRequest)
    const request = await ask({ name: 'kanon_nonrev_at:0' }).finally(() => createRequest.mockRestore())
    await until(async () => (await verifier.proofs.getById(request.id)).state === ProofState.Abandoned)
    expect(await verifier.proofs.getById(request.id)).toMatchObject({
      errorMessage: 'abandoned: the proof request asks for did:kanon non-revocation in a way that is not supported',
    })
    expect(await holder.proofs.findAllByQuery({ threadId: request.threadId })).toEqual([])
  })
})

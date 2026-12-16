import { anoncreds } from '@hyperledger/anoncreds-nodejs'
import { Store, askar } from '@openwallet-foundation/askar-nodejs'

import { createServer } from 'node:net'

import type { DidCommProofExchangeRecord } from '@credo-ts/didcomm'

import { uuidV4 } from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsDidCommProofFormatService, AnonCredsHolderServiceSymbol, AnonCredsModule } from '@credo-ts/anoncreds'
import { AskarModule, AskarStoreManager } from '@credo-ts/askar'
import { Agent, ConsoleLogger } from '@credo-ts/core'
import { DidCommAutoAcceptProof, DidCommHttpOutboundTransport, DidCommModule, DidCommProofState, DidCommProofV2Protocol } from '@credo-ts/didcomm'
import { DidCommHttpInboundTransport, agentDependencies } from '@credo-ts/node'

import { KanonAnonCredsProofFormatService, KanonAnonCredsRegistry, KanonModule, KanonRevocationSyncService } from '../src'
import { KANON_REVOCATION_RECORD_VERSION, saveRevocationRecord } from '../src/revocation/records'
import { BASE_OPTIONS, CRED_DEF_ID } from './helpers'

type RefusalAgent = Agent<{ askar: AskarModule; anoncreds: AnonCredsModule; kanon: KanonModule; didcomm: DidCommModule }>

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
    config: { logger: new ConsoleLogger(), allowInsecureHttpUrls: true },
    dependencies: agentDependencies,
    modules: {
      askar: new AskarModule({
        askar,
        store: { id: `${name}-${uuidV4()}`, key: Store.generateRawKey(), keyDerivationMethod: 'raw', database: { type: 'sqlite', config: { inMemory: true } } },
      }),
      anoncreds: new AnonCredsModule({ anoncreds, registries: [new KanonAnonCredsRegistry()] }),
      kanon: new KanonModule({ ...BASE_OPTIONS, revocation: { syncIntervalMs: 0 } }),
      didcomm: new DidCommModule({
        endpoints: [`http://127.0.0.1:${port}`],
        transports: { inbound: [new DidCommHttpInboundTransport({ port })], outbound: [new DidCommHttpOutboundTransport()] },
        connections: { autoAcceptConnections: true },
        proofs: {
          autoAcceptProofs: DidCommAutoAcceptProof.Always,
          proofProtocols: [new DidCommProofV2Protocol({ proofFormats: [new KanonAnonCredsProofFormatService()] })],
        },
        mediator: false,
        mediationRecipient: false,
        messagePickup: false,
      }),
    },
  })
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
    const oob = await verifier.didcomm.oob.createInvitation({ autoAcceptConnection: true })
    await holder.didcomm.oob.receiveInvitation(oob.outOfBandInvitation, { label: 'holder', autoAcceptConnection: true, autoAcceptInvitation: true })
    await until(async () => (await verifier.didcomm.connections.findAllByOutOfBandId(oob.id)).some((c) => c.isReady))
    ;[{ id: connectionId }] = await verifier.didcomm.connections.findAllByOutOfBandId(oob.id)
  })

  afterAll(async () => {
    await holder.shutdown()
    await verifier.shutdown()
  })

  async function ask(kanonNonRev: { name: string }): Promise<{ id: string; threadId: string }> {
    return verifier.didcomm.proofs.requestProof({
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
    await until(async () => (await verifier.didcomm.proofs.getById(request.id)).state === DidCommProofState.Abandoned)
    expect(await verifier.didcomm.proofs.getById(request.id)).toMatchObject({ errorMessage: 'abandoned: the credential for this proof request is revoked' })
    expect(await holder.didcomm.proofs.findAllByQuery({ threadId: request.threadId })).toMatchObject([
      { state: DidCommProofState.Abandoned, errorMessage: 'credential_revoked: every credential that matches name is revoked' },
    ])
  })

  it('leaves a request about a past date for the person, and selects the credential that was live then', async () => {
    const request = await ask({ name: 'kanon_nonrev_at:1700000499' })
    const received = async (): Promise<DidCommProofExchangeRecord[]> => holder.didcomm.proofs.findAllByQuery({ threadId: request.threadId })
    await until(async () => (await received()).length === 1)
    const [record] = await received()
    const { proofFormats } = await holder.didcomm.proofs.selectCredentialsForRequest({ proofExchangeRecordId: record.id })
    expect(proofFormats).toMatchObject({ anoncreds: { attributes: { name: { credentialId: 'cred-1', revoked: true } } } })
    expect((await received())[0]).toMatchObject({ state: DidCommProofState.RequestReceived, autoAcceptProof: DidCommAutoAcceptProof.Never })
    expect(await verifier.didcomm.proofs.getById(request.id)).toMatchObject({ state: DidCommProofState.RequestSent })
  })

  it('answers a malformed request with a problem report and keeps no exchange', async () => {
    const createRequest = vi.spyOn(KanonAnonCredsProofFormatService.prototype, 'createRequest').mockImplementation(AnonCredsDidCommProofFormatService.prototype.createRequest)
    const request = await ask({ name: 'kanon_nonrev_at:0' }).finally(() => createRequest.mockRestore())
    await until(async () => (await verifier.didcomm.proofs.getById(request.id)).state === DidCommProofState.Abandoned)
    expect(await verifier.didcomm.proofs.getById(request.id)).toMatchObject({
      errorMessage: 'abandoned: the proof request asks for did:kanon non-revocation in a way that is not supported',
    })
    expect(await holder.didcomm.proofs.findAllByQuery({ threadId: request.threadId })).toEqual([])
  })
})

describe('KanonModule on Agent.initialize', () => {
  it('starts the revocation sync only after askar provisioned the store', async () => {
    const provisionStore = vi.spyOn(AskarStoreManager.prototype, 'provisionStore')
    const startSync = vi.spyOn(KanonRevocationSyncService.prototype, 'start')
    const agent = await startAgent('agent')
    try {
      expect(startSync).toHaveBeenCalledAfter(provisionStore)
    } finally {
      await agent.shutdown()
      vi.restoreAllMocks()
    }
  })
})

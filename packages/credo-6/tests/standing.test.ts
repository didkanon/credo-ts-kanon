import type { CredDefAuthorizationWithVdr, KanonV2Client, OrgCapabilities } from '@ajna-inc/kanon-sdk/v2'
import type { AgentContext } from '@credo-ts/core'

import { AnonCredsHolderServiceSymbol } from '@credo-ts/anoncreds'
import { EventEmitter, GenericRecordsApi, InjectionSymbols } from '@credo-ts/core'
import {
  DidCommCredentialEventTypes,
  DidCommCredentialExchangeRepository,
  DidCommCredentialState,
  DidCommCredentialsApi,
} from '@credo-ts/didcomm'

import { KanonApi } from '../src/KanonApi'
import { KanonRevocationSyncService } from '../src/revocation/KanonRevocationSyncService'
import { KANON_OFFER_STANDING_RECORD_VERSION, KanonEventTypes, KanonIssuerStandingService, readIssuerStanding } from '../src/standing'

import { CRED_DEF_ID, DID, asTenant, fakeContext } from './helpers'

const INDY_CRED_DEF = 'did:indy:sovrin:Th7MpTaRZVRYnPiabds81Y/anoncreds/v0/CLAIM_DEF/1/default'

const approved: CredDefAuthorizationWithVdr = {
  credDef: 'APPROVED',
  issuerOrg: 'APPROVED',
  did: 'APPROVED',
  schema: 'APPROVED',
  grant: 'APPROVED',
  schemaOwnerOrg: 'APPROVED',
  schemaKind: 'ORG_OWNED',
  authorized: true,
  vdrActive: true,
}
const caps: OrgCapabilities = { canRegisterDid: true, canCreateOwnSchemas: true, canIssue: true }

function chain(auth: Partial<CredDefAuthorizationWithVdr> = {}, orgCaps: Partial<OrgCapabilities> = {}): Partial<KanonV2Client> {
  return {
    getCredDefAuthorization: vi.fn().mockResolvedValue({ ...approved, ...auth }),
    getOrgCapabilities: vi.fn().mockResolvedValue({ ...caps, ...orgCaps }),
  }
}

interface StoredRecord {
  id: string
  content: Record<string, unknown>
  tags: Record<string, string>
}

class MemoryGenericRecords {
  public readonly records = new Map<string, StoredRecord>()
  public readonly writes = vi.fn()
  private next = 0

  public async save({ content, tags }: { content: Record<string, unknown>; tags: Record<string, string> }): Promise<StoredRecord> {
    const record = { id: `g${this.next++}`, content: structuredClone(content), tags: { ...tags } }
    this.records.set(record.id, record)
    this.writes(record.id)
    return structuredClone(record)
  }

  public async update(record: StoredRecord): Promise<void> {
    this.records.set(record.id, structuredClone(record))
    this.writes(record.id)
  }

  public async findAllByQuery(query: Record<string, string>): Promise<StoredRecord[]> {
    return [...this.records.values()].filter((r) => Object.entries(query).every(([k, v]) => r.tags[k] === v)).map((r) => structuredClone(r))
  }
}

interface Exchange {
  id: string
  state: DidCommCredentialState
  metadata: Record<string, unknown>
}

/** Replaces the whole record on update with no version check, like AskarStorageService. */
class MemoryExchanges {
  public readonly stored = new Map<string, Exchange>()
  public readonly update = vi.fn(async (_: AgentContext, record: Exchange): Promise<void> => {
    this.stored.set(record.id, structuredClone(record))
  })

  public async getById(_: AgentContext, id: string): Promise<Exchange> {
    const record = this.stored.get(id)
    if (record === undefined) throw new Error(`no exchange ${id}`)
    return structuredClone(record)
  }
}

interface Wallet {
  agentContext: AgentContext
  standing: KanonIssuerStandingService
  client: Partial<KanonV2Client>
  record: Exchange
  exchanges: MemoryExchanges
  generic: MemoryGenericRecords
  offer: Record<string, unknown> | undefined
  emitted: unknown[]
  listeners: Map<string, (event: unknown) => Promise<void>>
  warn: ReturnType<typeof vi.fn>
  registered: Map<unknown, unknown>
  getFormatData: ReturnType<typeof vi.fn>
}

function wallet(client: Partial<KanonV2Client>, offerCredDefId: string | undefined = CRED_DEF_ID): Wallet {
  const { agentContext, service, registered, logger } = fakeContext(client)
  const standing = new KanonIssuerStandingService(service)
  const record: Exchange = { id: 'exchange-1', state: DidCommCredentialState.OfferReceived, metadata: {} }
  const exchanges = new MemoryExchanges()
  exchanges.stored.set(record.id, structuredClone(record))
  const w: Wallet = {
    agentContext,
    standing,
    client,
    record,
    exchanges,
    generic: new MemoryGenericRecords(),
    offer: offerCredDefId === undefined ? undefined : { anoncreds: { cred_def_id: offerCredDefId } },
    emitted: [],
    listeners: new Map(),
    warn: logger.warn,
    registered,
    getFormatData: vi.fn(async () => ({ offer: w.offer })),
  }
  registered.set(DidCommCredentialsApi, { getFormatData: w.getFormatData })
  registered.set(DidCommCredentialExchangeRepository, exchanges)
  registered.set(GenericRecordsApi, w.generic)
  registered.set(EventEmitter, {
    emit: (_: AgentContext, event: unknown) => w.emitted.push(event),
    on: (type: string, listener: (event: unknown) => Promise<void>) => w.listeners.set(type, listener),
    off: (type: string) => w.listeners.delete(type),
  })
  registered.set(AnonCredsHolderServiceSymbol, {
    getCredential: vi.fn(async (_: AgentContext, { id }: { id: string }) => ({
      credentialDefinitionId: id === 'indy-cred' ? INDY_CRED_DEF : CRED_DEF_ID,
    })),
  })
  return w
}

function api(w: Wallet): KanonApi {
  return new KanonApi(w.agentContext, {} as KanonRevocationSyncService, w.standing)
}

function offerEvent(w: Wallet, state: DidCommCredentialState, contextCorrelationId = 'default'): unknown {
  return {
    type: DidCommCredentialEventTypes.DidCommCredentialStateChanged,
    payload: { credentialExchangeRecord: { ...w.record, state }, previousState: null },
    metadata: { contextCorrelationId },
  }
}

interface Deferred {
  promise: Promise<void>
  resolve: () => void
}

function deferred(): Deferred {
  let resolve = (): void => undefined
  const promise = new Promise<void>((r) => (resolve = r))
  return { promise, resolve }
}

describe('readIssuerStanding', () => {
  it('allows only an APPROVED org with canIssue, an APPROVED DID and an APPROVED cred def', async () => {
    const client = chain()
    const standing = await readIssuerStanding(async () => client as KanonV2Client, CRED_DEF_ID)
    expect(standing).toMatchObject({
      credentialDefinitionId: CRED_DEF_ID,
      issuerId: DID,
      status: 'allowed',
      allowedToIssue: true,
      reasons: [],
      orgStatus: 'APPROVED',
      canIssue: true,
      didStatus: 'APPROVED',
      credDefStatus: 'APPROVED',
      vdrActive: true,
      schemaStatus: 'APPROVED',
      schemaOwnerOrgStatus: 'APPROVED',
    })
    expect(client.getOrgCapabilities).toHaveBeenCalledWith(DID)
  })

  it.each([
    [{ issuerOrg: 'SUSPENDED' }, {}, 'issuer org is SUSPENDED'],
    [{}, { canIssue: false }, 'issuer org does not have canIssue'],
    [{ did: 'SUSPENDED' }, {}, 'issuer DID is SUSPENDED'],
    [{ did: 'ARCHIVED' }, {}, 'issuer DID is ARCHIVED'],
    [{ credDef: 'REVOKED' }, {}, 'cred def is REVOKED'],
    [{ vdrActive: false }, {}, 'VDR wyedu is not active'],
    [{ schema: 'REVOKED', authorized: false }, {}, 'cred def is not authorized for VER-001 (schema REVOKED, schemaOwnerOrg APPROVED)'],
    [{ schemaOwnerOrg: 'REVOKED', authorized: false }, {}, 'cred def is not authorized for VER-001 (schema APPROVED, schemaOwnerOrg REVOKED)'],
  ] as const)('is not allowed when %j %j', async (auth, orgCaps, reason) => {
    const standing = await readIssuerStanding(async () => chain(auth, orgCaps) as KanonV2Client, CRED_DEF_ID)
    expect(standing.status).toBe('notAllowed')
    expect(standing.allowedToIssue).toBe(false)
    expect(standing.reasons).toEqual([reason])
  })

  it('allows a SUSPENDED schema that VER-001 still authorizes', async () => {
    const standing = await readIssuerStanding(async () => chain({ schema: 'SUSPENDED', authorized: true }) as KanonV2Client, CRED_DEF_ID)
    expect(standing).toMatchObject({ allowedToIssue: true, reasons: [], schemaStatus: 'SUSPENDED' })
  })

  it('lists every reason, even when the authorization VER-001 uses still says authorized', async () => {
    const standing = await readIssuerStanding(
      async () => chain({ issuerOrg: 'SUSPENDED', did: 'SUSPENDED', authorized: true }, { canIssue: false }) as KanonV2Client,
      CRED_DEF_ID
    )
    expect(standing.reasons).toEqual(['issuer org is SUSPENDED', 'issuer DID is SUSPENDED', 'issuer org does not have canIssue'])
  })

  it('is unknown, not notAllowed, with the read error as a reason, when a read fails or the chain is down', async () => {
    const reads = await readIssuerStanding(
      async () =>
        ({
          getCredDefAuthorization: vi.fn().mockResolvedValue({ error: 'internalError', message: 'bad answer' }),
          getOrgCapabilities: vi.fn().mockResolvedValue({ error: 'internalError', message: 'boom' }),
        }) as unknown as KanonV2Client,
      CRED_DEF_ID
    )
    expect(reads).toMatchObject({ status: 'unknown', allowedToIssue: false })
    expect(reads.reasons).toEqual([
      'cred def authorization could not be read (internalError): bad answer',
      'issuer org capabilities could not be read (internalError): boom',
    ])
    expect(reads.orgStatus).toBeUndefined()
    const down = await readIssuerStanding(async () => Promise.reject(new Error('connect ECONNREFUSED 127.0.0.1:8660')), CRED_DEF_ID)
    expect(down).toMatchObject({ status: 'unknown', allowedToIssue: false, reasons: ['chain read failed: connect ECONNREFUSED 127.0.0.1:8660'] })
    const oneRead = await readIssuerStanding(
      async () => ({ ...chain(), getOrgCapabilities: vi.fn().mockResolvedValue({ error: 'internalError', message: 'boom' }) }) as unknown as KanonV2Client,
      CRED_DEF_ID
    )
    expect(oneRead).toMatchObject({ status: 'unknown', orgStatus: 'APPROVED' })
  })

  it('is notAllowed when one read answers with a status that rules the issuer out, even if the other read failed', async () => {
    const standing = await readIssuerStanding(
      async () =>
        ({
          ...chain({ issuerOrg: 'SUSPENDED' }),
          getOrgCapabilities: vi.fn().mockResolvedValue({ error: 'internalError', message: 'boom' }),
        }) as unknown as KanonV2Client,
      CRED_DEF_ID
    )
    expect(standing).toMatchObject({ status: 'notAllowed', allowedToIssue: false })
    expect(standing.reasons).toEqual(['issuer org is SUSPENDED', 'issuer org capabilities could not be read (internalError): boom'])
    const missing = await readIssuerStanding(
      async () => ({ ...chain(), getCredDefAuthorization: vi.fn().mockResolvedValue({ error: 'notFound', message: 'CredDefNotFound()' }) }) as unknown as KanonV2Client,
      CRED_DEF_ID
    )
    expect(missing).toMatchObject({ status: 'notAllowed', reasons: ['cred def authorization could not be read (notFound): CredDefNotFound()'] })
  })

  it('throws for an id that is not a did:kanon cred def', async () => {
    await expect(readIssuerStanding(async () => chain() as KanonV2Client, DID)).rejects.toMatchObject({ code: 'invalidId' })
  })
})

describe('KanonApi.getIssuerStanding', () => {
  it('takes a cred def id or a stored credential id, and returns null for a non did:kanon cred def', async () => {
    const w = wallet(chain({ issuerOrg: 'SUSPENDED' }))
    const kanon = api(w)
    expect(await kanon.getIssuerStanding(CRED_DEF_ID)).toMatchObject({ allowedToIssue: false, orgStatus: 'SUSPENDED' })
    expect(await kanon.getIssuerStanding('kanon-cred')).toMatchObject({ credentialDefinitionId: CRED_DEF_ID, allowedToIssue: false })
    expect(await kanon.getIssuerStanding('indy-cred')).toBeNull()
    expect(await kanon.getIssuerStanding(INDY_CRED_DEF)).toBeNull()
    expect(w.client.getCredDefAuthorization).toHaveBeenCalledTimes(2)
  })
})

describe('credential offer warning', () => {
  it('stores the standing apart from the exchange and emits KanonIssuerNotAllowed when the issuer may not issue', async () => {
    const w = wallet(chain({ issuerOrg: 'SUSPENDED' }))
    const standing = await w.standing.checkOffer(w.agentContext, w.record.id)
    expect(standing?.allowedToIssue).toBe(false)
    expect(await api(w).getOfferIssuerStanding(w.record.id)).toEqual(standing)
    expect([...w.generic.records.values()][0].tags).toEqual({
      kanonOfferStanding: KANON_OFFER_STANDING_RECORD_VERSION,
      credentialExchangeRecordId: w.record.id,
    })
    expect(w.exchanges.update).not.toHaveBeenCalled()
    expect(w.emitted).toEqual([{ type: KanonEventTypes.KanonIssuerNotAllowed, payload: { credentialExchangeRecordId: w.record.id, standing } }])
    expect(w.warn).toHaveBeenCalledWith(expect.stringContaining('issuer org is SUSPENDED'))
  })

  it('stores the standing but emits nothing for an issuer that may issue', async () => {
    const w = wallet(chain())
    expect((await w.standing.checkOffer(w.agentContext, w.record.id))?.allowedToIssue).toBe(true)
    expect(await api(w).getOfferIssuerStanding(w.record.id)).toMatchObject({ allowedToIssue: true })
    expect(w.emitted).toEqual([])
  })

  it('warns but emits no KanonIssuerNotAllowed when the chain cannot be read, and reads a stored unknown again', async () => {
    const client = chain()
    vi.mocked(client.getCredDefAuthorization!).mockRejectedValueOnce(new Error('connect ECONNREFUSED 127.0.0.1:8660'))
    const w = wallet(client)
    expect(await w.standing.checkOffer(w.agentContext, w.record.id)).toMatchObject({ status: 'unknown', allowedToIssue: false })
    expect(w.emitted).toEqual([])
    expect(w.warn).toHaveBeenCalledWith(expect.stringContaining('could not check the issuer standing'))
    expect(w.warn).not.toHaveBeenCalledWith(expect.stringContaining('may not issue now'))

    vi.mocked(client.getCredDefAuthorization!).mockResolvedValue({ ...approved, issuerOrg: 'SUSPENDED' })
    expect(await api(w).getOfferIssuerStanding(w.record.id)).toMatchObject({ status: 'notAllowed', orgStatus: 'SUSPENDED' })
    expect(w.emitted).toHaveLength(1)
    expect(await api(w).getOfferIssuerStanding(w.record.id)).toMatchObject({ status: 'notAllowed' })
    expect(client.getCredDefAuthorization).toHaveBeenCalledTimes(2)
    expect(w.generic.records.size).toBe(1)
  })

  it('replaces the stored standing when the same exchange gets a new offer', async () => {
    const client = chain({ issuerOrg: 'SUSPENDED' })
    const w = wallet(client)
    await w.standing.checkOffer(w.agentContext, w.record.id)
    vi.mocked(client.getCredDefAuthorization!).mockResolvedValue(approved)
    await w.standing.checkOffer(w.agentContext, w.record.id)
    expect(w.generic.records.size).toBe(1)
    expect(await api(w).getOfferIssuerStanding(w.record.id)).toMatchObject({ allowedToIssue: true })
  })

  it('makes no chain read and stores nothing for an offer that is not did:kanon', async () => {
    const w = wallet(chain(), INDY_CRED_DEF)
    expect(await w.standing.checkOffer(w.agentContext, w.record.id)).toBeNull()
    expect(w.client.getCredDefAuthorization).not.toHaveBeenCalled()
    expect(await api(w).getOfferIssuerStanding(w.record.id)).toBeNull()
  })

  it.each(['before', 'after'] as const)(
    'an auto accept that writes its stale copy %s the standing check finishes keeps request-sent and the warning',
    async (when) => {
      const client = chain({ issuerOrg: 'SUSPENDED' })
      const chainRead = deferred()
      vi.mocked(client.getCredDefAuthorization!).mockImplementation(async () => {
        await chainRead.promise
        return { ...approved, issuerOrg: 'SUSPENDED' }
      })
      const w = wallet(client)
      w.standing.start(w.agentContext)
      const stale = await w.exchanges.getById(w.agentContext, w.record.id)
      const accept = async (): Promise<void> => {
        stale.state = DidCommCredentialState.RequestSent
        stale.metadata['_anoncreds/credentialRequest'] = { nonce: '1' }
        await w.exchanges.update(w.agentContext, stale)
      }

      const check = w.listeners.get(DidCommCredentialEventTypes.DidCommCredentialStateChanged)?.(
        offerEvent(w, DidCommCredentialState.OfferReceived)
      )
      if (when === 'before') {
        await accept()
        chainRead.resolve()
        await check
      } else {
        chainRead.resolve()
        await check
        await accept()
      }

      expect(await w.exchanges.getById(w.agentContext, w.record.id)).toEqual({
        id: w.record.id,
        state: DidCommCredentialState.RequestSent,
        metadata: { '_anoncreds/credentialRequest': { nonce: '1' } },
      })
      expect(w.exchanges.update).toHaveBeenCalledTimes(1)
      expect(await api(w).getOfferIssuerStanding(w.record.id)).toMatchObject({ allowedToIssue: false, orgStatus: 'SUSPENDED' })
      expect(w.emitted).toHaveLength(1)
    }
  )

  it('checks received offers from the event, never blocks them, and stops on stop', async () => {
    const w = wallet(chain({ credDef: 'SUSPENDED' }))
    w.standing.start(w.agentContext)
    const listener = w.listeners.get(DidCommCredentialEventTypes.DidCommCredentialStateChanged)
    expect(listener).toBeDefined()
    await listener?.(offerEvent(w, DidCommCredentialState.RequestSent))
    expect(w.emitted).toEqual([])
    await listener?.(offerEvent(w, DidCommCredentialState.OfferReceived))
    expect(w.emitted).toHaveLength(1)

    w.getFormatData.mockImplementationOnce(async () => {
      throw new Error('no offer message')
    })
    await expect(listener?.(offerEvent(w, DidCommCredentialState.OfferReceived))).resolves.toBeUndefined()
    expect(w.warn).toHaveBeenCalledWith(expect.stringContaining('no offer message'))

    w.standing.stop(w.agentContext)
    expect(w.listeners.size).toBe(0)
  })

  it('runs a tenant offer in that tenant context and ends the session', async () => {
    const w = wallet(chain({ issuerOrg: 'REVOKED' }))
    const tenant = asTenant(w.agentContext)
    const provider = {
      getAgentContextForContextCorrelationId: vi.fn(async () => tenant),
      endSessionForAgentContext: vi.fn(async () => undefined),
    }
    w.registered.set(InjectionSymbols.AgentContextProvider, provider)
    w.standing.start(w.agentContext)
    await w.listeners.get(DidCommCredentialEventTypes.DidCommCredentialStateChanged)?.(
      offerEvent(w, DidCommCredentialState.OfferReceived, 'tenant-1')
    )
    expect(provider.getAgentContextForContextCorrelationId).toHaveBeenCalledWith('tenant-1')
    expect(w.emitted).toEqual([expect.objectContaining({ payload: expect.objectContaining({ credentialExchangeRecordId: w.record.id }) })])
    expect(provider.endSessionForAgentContext).toHaveBeenCalledWith(tenant)
  })
})

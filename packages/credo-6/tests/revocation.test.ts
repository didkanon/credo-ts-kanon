import type { AnonCredsProofRequest } from '@credo-ts/anoncreds'
import type { DidCommInboundMessageContext, DidCommProofExchangeRecord } from '@credo-ts/didcomm'
import type { KanonCircuitInput, KanonPoseidon, KanonProver, KanonV2Client, NonRevocationProofEntry, RevocationChunk, SyncedCredential } from '@veridid/kanon-sdk/v2'

import {
  CHUNK_SIZE,
  KANON_PINNED_CIRCUITS,
  KanonRevocationError,
  LIVE,
  NOW,
  SnarkjsKanonProver,
  createNonRevocationPresentation,
  credDefFeltOf,
  decodeNonRevocationWire,
  loadKanonPoseidon,
  nodeFileLoader,
  parseObjectId as parseKanonObjectId,
  pathFromChunk,
  publicSignalsOf,
  rootFromPath,
  subProofStatement,
  zeroHashes,
} from '@veridid/kanon-sdk/v2'
import { AnonCredsDidCommProofFormatService, AnonCredsHolderServiceSymbol, AnonCredsLinkSecretRepository } from '@credo-ts/anoncreds'
import { GenericRecordsApi, JsonEncoder } from '@credo-ts/core'
import {
  DidCommAttachment,
  DidCommAttachmentData,
  DidCommAutoAcceptProof,
  DidCommProblemReportMessage,
  DidCommProofState,
  DidCommProofsModuleConfig,
} from '@credo-ts/didcomm'
import { sha256 } from 'ethers'

import { KanonAnonCredsProofFormatService, KanonWrappedAnonCredsHolderService } from '../src/anoncreds'
import { abandonRefusedProofExchange } from '../src/anoncreds/formats/KanonAnonCredsProofFormatService'
import { KanonApi } from '../src/KanonApi'
import { KanonModuleConfig, type KanonModuleConfigOptions } from '../src/KanonModuleConfig'
import {
  ACTIVATION_TIMEOUT_MS,
  KANON_REVOCATION_RECORD_VERSION,
  KanonProverProvider,
  KanonRevocationSyncService,
  MAX_ARTIFACT_BYTES,
  type KanonFetch,
  type KanonRevocationRecordContent,
  PENDING_NONREV_VALUE,
  toSnarkjsProof,
  withoutNonRevReferent,
} from '../src/revocation'
import { receivedAsOf } from '../src/revocation/proofRequest'
import { saveRevocationRecord } from '../src/revocation/records'

import { BASE_OPTIONS, CIRCUIT_BUILD_DIR, CRED_DEF_ID, HAVE_CIRCUIT_ARTIFACTS, fakeContext, revocationVectors, snarkjsGroth16 } from './helpers'

// Issued and revoked dates the tests share, in unix seconds.
const ISSUED = 1_700_000_000
const REVOKED = 1_700_000_500

function datedReferent(asOf: number): { kanon_nonrev: { name: string } } {
  return { kanon_nonrev: { name: `kanon_nonrev_at:${asOf}` } }
}

describe('proof requests', () => {
  const request = { name: 'p', version: '1', nonce: '1', requested_attributes: { name: { name: 'name' } }, requested_predicates: {} }
  const api = new KanonApi({} as never, {} as never, {} as never)

  it('prepareProofRequest asks about now, or about a past moment, and never swaps one for the other', () => {
    const now = api.prepareProofRequest(request)
    expect(now.requested_attributes).toEqual({ name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } })
    expect(api.prepareProofRequest(now)).toEqual(now)
    const dated = api.prepareProofRequest(request, { asOf: BigInt(ISSUED) })
    expect(dated.requested_attributes).toEqual({ name: { name: 'name' }, ...datedReferent(ISSUED) })
    expect(() => api.prepareProofRequest(now, { asOf: BigInt(ISSUED) })).toThrow(KanonRevocationError)
    expect(() => api.prepareProofRequest(dated)).toThrow(KanonRevocationError)
    expect(request.requested_attributes).toEqual({ name: { name: 'name' } })
  })

  it('withoutNonRevReferent drops only kanon_nonrev', () => {
    expect(withoutNonRevReferent({ ...request, requested_attributes: { name: { name: 'name' }, ...datedReferent(1) } })).toEqual(request)
  })

  it('receivedAsOf refuses non_revoked only where a holder can be sure it is past', () => {
    const received = (kanon: object, to?: number): bigint | undefined =>
      receivedAsOf({
        requested_attributes: { name: { name: 'name', restrictions: [{ cred_def_id: CRED_DEF_ID }] }, ...kanon },
        ...(to !== undefined && { non_revoked: { to } }),
      })
    expect(received({})).toBeUndefined()
    expect(received({ kanon_nonrev: { name: 'kanon_nonrev' } }, 1)).toBe(NOW)
    expect(received(datedReferent(ISSUED))).toBe(BigInt(ISSUED))
    expect(received(datedReferent(ISSUED), ISSUED - 60)).toBe(BigInt(ISSUED))
    expect(() => received(datedReferent(ISSUED), ISSUED - 61)).toThrow(/past non_revoked/)
  })
})

function attachment(data: unknown): DidCommAttachment {
  return new DidCommAttachment({ id: 'a', mimeType: 'application/json', data: new DidCommAttachmentData({ base64: JsonEncoder.toBase64(data) }) })
}

function expectRevokedProblemReport(e: unknown, ctx: ReturnType<typeof fakeContext>, reason: string): void {
  expect(e).toMatchObject({ code: 'credential_revoked', message: reason })
  expectProblemReport(e, 'the credential for this proof request is revoked')
  expect(ctx.logger.warn).toHaveBeenCalledWith(expect.stringContaining(`refused, credential_revoked: ${reason}`))
}

function expectProblemReport(e: unknown, text: string): void {
  expect(e).toBeInstanceOf(KanonRevocationError)
  const report = (e as { problemReport?: DidCommProblemReportMessage }).problemReport
  expect(report).toBeInstanceOf(DidCommProblemReportMessage)
  expect(report?.type).toBe('https://didcomm.org/present-proof/2.0/problem-report')
  expect(report?.description).toEqual({ code: 'abandoned', en: text })
}

describe('KanonAnonCredsProofFormatService', () => {
  const proofRecord = { createdAt: new Date() } as DidCommProofExchangeRecord
  const credentialInfo = { credentialId: 'cred-1', attributes: { name: 'Alice' }, credentialDefinitionId: CRED_DEF_ID, schemaId: 's', methodName: 'kanon', linkSecretId: 'ls', revocationRegistryId: null, credentialRevocationId: null, createdAt: new Date(0), updatedAt: new Date(0) }
  const request: AnonCredsProofRequest = {
    name: 'p',
    version: '1',
    nonce: '42',
    requested_attributes: { name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } },
    requested_predicates: {},
  }

  function holderContext(matches: (typeof credentialInfo)[] = [credentialInfo]): { ctx: ReturnType<typeof fakeContext>; asked: string[] } {
    const asked: string[] = []
    const ctx = fakeContext({})
    ctx.registered.set(GenericRecordsApi, new MemoryGenericRecords())
    ctx.registered.set(AnonCredsHolderServiceSymbol, {
      generateNonce: () => '99',
      getCredentialsForProofRequest: async (_c: unknown, o: { attributeReferent: string }) => {
        asked.push(o.attributeReferent)
        return o.attributeReferent === 'name' || o.attributeReferent === 'gpa' ? matches.map((m) => ({ credentialInfo: m })) : []
      },
    })
    return { ctx, asked }
  }

  function kanonCredential(credentialId: string, updatedAt: number): typeof credentialInfo {
    return { ...credentialInfo, credentialId, updatedAt: new Date(updatedAt) }
  }

  async function storeState(
    ctx: ReturnType<typeof fakeContext>,
    credentialId: string,
    state: KanonRevocationRecordContent['state'],
    dates: { issuedAt?: number; revokedAt?: number } = {
      ...((state === 'active' || state === 'revoked') && { issuedAt: ISSUED }),
      ...(state === 'revoked' && { revokedAt: REVOKED }),
    }
  ): Promise<void> {
    await saveRevocationRecord(ctx.agentContext, {
      version: KANON_REVOCATION_RECORD_VERSION,
      credDefId: CRED_DEF_ID,
      linkSecretId: 'ls',
      blind: '1',
      commitment: '2',
      requestNonce: credentialId,
      startBlock: 100,
      state,
      credentialId,
      leaf: '777',
      ...dates,
    })
  }

  const withPredicate: AnonCredsProofRequest = {
    ...request,
    requested_predicates: { gpa: { name: 'gpa', p_type: '>=', p_value: 3 } },
  }

  it.each([
    ['revoked', 'live-old'],
    ['activating', 'live-old'],
    ['failed', 'live-old'],
    ['active', 'new'],
  ] as const)('auto-selection picks the older active credential over a newer %s one of the same cred def', async (newState, expected) => {
    const { ctx } = holderContext([kanonCredential('live-old', 1000), kanonCredential('new', 2000)])
    await storeState(ctx, 'live-old', 'active')
    await storeState(ctx, 'new', newState)
    const selected = await new KanonAnonCredsProofFormatService().selectCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(withPredicate),
    })
    expect(selected.attributes.name.credentialId).toBe(expected)
    expect(selected.predicates.gpa.credentialId).toBe(expected)
    expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: PENDING_NONREV_VALUE })
  })

  it('getCredentialsForRequest flags revoked KNR-2 credentials, drops them by default and lists live ones first', async () => {
    const { ctx } = holderContext([kanonCredential('plain', 500), kanonCredential('live-old', 1000), kanonCredential('revoked-new', 2000)])
    await storeState(ctx, 'live-old', 'active')
    await storeState(ctx, 'revoked-new', 'revoked')
    const service = new KanonAnonCredsProofFormatService()
    const all = await service.getCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(withPredicate),
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    expect(all.attributes.name.map((m) => [m.credentialId, m.revoked])).toEqual([
      ['live-old', false],
      ['plain', undefined],
      ['revoked-new', true],
    ])
    expect(all.predicates.gpa.map((m) => m.credentialId)).toEqual(['live-old', 'plain', 'revoked-new'])
    const live = await service.getCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(withPredicate) })
    expect(live.attributes.name.map((m) => m.credentialId)).toEqual(['live-old', 'plain'])
    expect(live.predicates.gpa.map((m) => m.credentialId)).toEqual(['live-old', 'plain'])
  })

  it('auto-selection refuses to send a revoked credential when every match is revoked', async () => {
    const { ctx } = holderContext([kanonCredential('revoked-old', 1000), kanonCredential('revoked-new', 2000)])
    await storeState(ctx, 'revoked-old', 'revoked')
    await storeState(ctx, 'revoked-new', 'revoked')
    const service = new KanonAnonCredsProofFormatService()
    await expect(service.selectCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request) })).rejects.toMatchObject({
      code: 'credential_revoked',
    })
    expectRevokedProblemReport(
      await service.acceptRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request), attachmentId: 'presentation' }).catch((e: unknown) => e),
      ctx,
      'every credential that matches name is revoked'
    )
    const anyway = await service.selectCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(request),
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    expect(anyway.attributes.name).toMatchObject({ credentialId: 'revoked-new', revoked: true })
  })

  it('acceptRequest answers credential_revoked from proof creation the same way and passes other errors through', async () => {
    const { ctx } = holderContext()
    await storeState(ctx, 'cred-1', 'active')
    const service = new KanonAnonCredsProofFormatService()
    const accept = (): Promise<unknown> =>
      service.acceptRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request), attachmentId: 'presentation' })
    const stock = vi.spyOn(AnonCredsDidCommProofFormatService.prototype, 'acceptRequest')
    try {
      const revoked = new KanonRevocationError('credential_revoked', 'credential cred-1 is revoked')
      stock.mockRejectedValueOnce(revoked)
      await expect(accept()).rejects.toBe(revoked)
      expectRevokedProblemReport(revoked, ctx, 'credential cred-1 is revoked')
      const activating = new KanonRevocationError('credential_activating', 'credential cred-1 is activating')
      stock.mockRejectedValueOnce(activating)
      await expect(accept()).rejects.toBe(activating)
    } finally {
      stock.mockRestore()
    }
  })

  describe('a dated request', () => {
    const at = (asOf: number): AnonCredsProofRequest => ({ ...request, requested_attributes: { name: { name: 'name' }, ...datedReferent(asOf) } })

    it.each([
      ['before the revoke: both were live, the newer one wins', REVOKED - 1, ['revoked-new', 'live-old'], 'revoked-new'],
      ['at the revoke second: only the live one', REVOKED, ['live-old'], 'live-old'],
      ['before the newer one was issued', ISSUED + 99, ['live-old'], 'live-old'],
    ])('matches by the dates, %s', async (_name, asOf, usable, picked) => {
      const { ctx } = holderContext([kanonCredential('live-old', 1000), kanonCredential('revoked-new', 2000)])
      await storeState(ctx, 'live-old', 'active')
      await storeState(ctx, 'revoked-new', 'revoked', { issuedAt: ISSUED + 100, revokedAt: REVOKED })
      const service = new KanonAnonCredsProofFormatService()
      const found = await service.getCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(at(asOf)) })
      expect(found.attributes.name.map((m) => m.credentialId)).toEqual(usable)
      expect(found.attributes.name.find((m) => m.credentialId === 'revoked-new')?.revoked).toBe(usable.includes('revoked-new') ? true : undefined)
      const selected = await service.selectCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(at(asOf)) })
      expect(selected.attributes.name.credentialId).toBe(picked)
      expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: PENDING_NONREV_VALUE })
    })

    it.each([
      [REVOKED, 'credential_revoked', 'the credential for this proof request was revoked at the requested time'],
      [ISSUED - 1, 'not_issued_yet', 'the credential for this proof request was not issued yet at the requested time'],
    ])('refuses when no match was live at %i', async (asOf, code, text) => {
      const { ctx } = holderContext()
      await storeState(ctx, 'cred-1', 'revoked')
      const e = await new KanonAnonCredsProofFormatService()
        .acceptRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(at(asOf)), attachmentId: 'presentation' })
        .catch((x: unknown) => x)
      expect(e).toMatchObject({ code })
      expectProblemReport(e, text)
    })

    it('is never accepted automatically, and a request for now keeps the agent setting', async () => {
      const { ctx } = holderContext()
      const service = new KanonAnonCredsProofFormatService()
      const received = async (asked: AnonCredsProofRequest): Promise<DidCommProofExchangeRecord> => {
        const record = { autoAcceptProof: DidCommAutoAcceptProof.Always } as DidCommProofExchangeRecord
        await service.processRequest(ctx.agentContext, { proofRecord: record, attachment: attachment(asked) })
        return record
      }
      expect((await received(at(ISSUED))).autoAcceptProof).toBe(DidCommAutoAcceptProof.Never)
      expect((await received(request)).autoAcceptProof).toBe(DidCommAutoAcceptProof.Always)
      const same = { proofRecord, proposalAttachment: attachment(at(ISSUED)), requestAttachment: attachment(at(ISSUED)) }
      expect(await service.shouldAutoRespondToProposal(ctx.agentContext, same)).toBe(false)
      expect(await service.shouldAutoRespondToRequest(ctx.agentContext, same)).toBe(false)
    })

    it('createRequest keeps a valid date and refuses one that is not past', async () => {
      const { ctx } = holderContext()
      const create = async (asOf: number): Promise<AnonCredsProofRequest> =>
        (
          await new KanonAnonCredsProofFormatService().createRequest(ctx.agentContext, { proofRecord, proofFormats: { anoncreds: at(asOf) } })
        ).attachment.getDataAsJson<AnonCredsProofRequest>()
      expect((await create(ISSUED)).requested_attributes).toEqual(at(ISSUED).requested_attributes)
      await expect(create(Math.floor(Date.now() / 1000) + 60)).rejects.toMatchObject({ code: 'as_of_in_future' })
    })
  })

  it.each([
    ['another name', { kanon_nonrev: { name: 'kanon_nonrev_at:01' } }],
    ['restrictions', { kanon_nonrev: { name: 'kanon_nonrev', restrictions: [{ cred_def_id: CRED_DEF_ID }] } }],
    ['another referent', { leak: { name: 'kanon_nonrev' } }],
  ])('processRequest refuses kanon_nonrev with %s and says so', async (_name, requested) => {
    const { ctx } = holderContext()
    const e = await new KanonAnonCredsProofFormatService()
      .processRequest(ctx.agentContext, { proofRecord, attachment: attachment({ ...request, requested_attributes: requested }) })
      .catch((x: unknown) => x)
    expect(e).toMatchObject({ code: 'invalidRequest' })
    expectProblemReport(e, 'the proof request asks for did:kanon non-revocation in a way that is not supported')
  })

  it('abandons the holder exchange only when the dispatcher sends the refusal, over a connection', async () => {
    const { ctx } = holderContext([kanonCredential('revoked-old', 1000)])
    await storeState(ctx, 'revoked-old', 'revoked')
    const updateState = vi.fn(async (_c: unknown, r: DidCommProofExchangeRecord, state: DidCommProofState) => {
      r.state = state
    })
    ctx.registered.set(DidCommProofsModuleConfig, { proofProtocols: [{ version: 'v2', updateState }] })
    const service = new KanonAnonCredsProofFormatService()
    const exchange = (): DidCommProofExchangeRecord => ({ id: 'p1', protocolVersion: 'v2', state: DidCommProofState.RequestReceived }) as DidCommProofExchangeRecord
    const dispatch = (connection: unknown, record: DidCommProofExchangeRecord, handler?: () => Promise<void>): Promise<unknown> =>
      abandonRefusedProofExchange(
        { agentContext: ctx.agentContext, connection } as unknown as DidCommInboundMessageContext,
        handler ??
          (async (): Promise<void> => {
            await service.acceptRequest(ctx.agentContext, { proofRecord: record, requestAttachment: attachment(request), attachmentId: 'presentation' })
          })
      ).catch((e: unknown) => e)

    const sent = exchange()
    expectRevokedProblemReport(await dispatch({ id: 'connection-1' }, sent), ctx, 'every credential that matches name is revoked')
    expect(sent).toMatchObject({ state: DidCommProofState.Abandoned, errorMessage: 'credential_revoked: every credential that matches name is revoked' })

    const connectionless = exchange()
    expectRevokedProblemReport(await dispatch(undefined, connectionless), ctx, 'every credential that matches name is revoked')
    expect(connectionless.state).toBe(DidCommProofState.RequestReceived)

    const other = new Error('not a refusal')
    expect(
      await dispatch({ id: 'connection-1' }, exchange(), async () => {
        throw other
      })
    ).toBe(other)
    expect(updateState).toHaveBeenCalledTimes(1)
  })

  it('createRequest adds the kanon_nonrev referent', async () => {
    const { ctx } = holderContext()
    const { attachment: a } = await new KanonAnonCredsProofFormatService().createRequest(ctx.agentContext, {
      proofRecord,
      proofFormats: { anoncreds: { name: 'p', version: '1', requested_attributes: { name: { name: 'name' } } } },
    })
    expect(a.getDataAsJson<AnonCredsProofRequest>().requested_attributes).toEqual({ name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } })
  })

  describe('a past non_revoked', () => {
    const INDY = 'WgWxqztrNooG92RXvxSTWv:3:CL:20:tag'
    const CREATED = 1_700_000_000
    const record = { createdAt: new Date(CREATED * 1000) } as DidCommProofExchangeRecord
    const past = { from: 0, to: CREATED - 61 }
    const now = { from: 0, to: CREATED - 60 }
    type Interval = { from: number; to: number }
    const dated = (credDefId: string | undefined, own?: Interval, top?: Interval): AnonCredsProofRequest => ({
      name: 'p',
      version: '1',
      nonce: '1',
      requested_attributes: {},
      requested_predicates: {
        age: { name: 'age', p_type: '>=', p_value: 18, ...(credDefId && { restrictions: [{ cred_def_id: credDefId }] }), ...(own && { non_revoked: own }) },
      },
      ...(top && { non_revoked: top }),
    })

    afterEach(() => {
      vi.restoreAllMocks()
    })

    it('is refused when the request is made, for did:kanon only', async () => {
      const { ctx } = holderContext()
      const create = (anoncreds: AnonCredsProofRequest): Promise<unknown> =>
        new KanonAnonCredsProofFormatService().createRequest(ctx.agentContext, { proofRecord: record, proofFormats: { anoncreds } })
      await expect(create(dated(CRED_DEF_ID, past))).rejects.toThrow(/requested_predicates\.age has a past non_revoked\.to 1699999939/)
      const current = { from: 0, to: Math.floor(Date.now() / 1000) }
      for (const ok of [dated(CRED_DEF_ID), dated(CRED_DEF_ID, current, past), dated(INDY, past, past), dated(undefined, past)]) {
        await expect(create(ok)).resolves.toBeDefined()
      }
    })

    it('is refused in a proposal, against the time the proposal arrived', async () => {
      const { ctx } = holderContext()
      const accept = (proposal: AnonCredsProofRequest): Promise<unknown> =>
        new KanonAnonCredsProofFormatService().acceptProposal(ctx.agentContext, { proofRecord: record, proposalAttachment: attachment(proposal) })
      await expect(accept(dated(CRED_DEF_ID, past))).rejects.toThrow(/past non_revoked/)
      await expect(accept(dated(CRED_DEF_ID, now))).resolves.toBeDefined()
    })

    it.each([
      ['rejects a did:kanon credential the request did not name', CRED_DEF_ID, dated(undefined, undefined, past), false],
      ['accepts a request for now answered later', CRED_DEF_ID, dated(undefined, undefined, now), true],
      ['accepts other methods', INDY, dated(undefined, undefined, past), true],
    ])('verification %s', async (_name, credDefId, asked, verified) => {
      const { ctx } = holderContext()
      ctx.registered.set(KanonModuleConfig, new KanonModuleConfig(BASE_OPTIONS))
      vi.spyOn(AnonCredsDidCommProofFormatService.prototype, 'processPresentation').mockResolvedValue(true)
      const proof = { identifiers: [{ schema_id: 's', cred_def_id: credDefId }], requested_proof: { predicates: { age: { sub_proof_index: 0 } } } }
      const options = { proofRecord: record, requestAttachment: attachment(asked), attachment: attachment(proof) }
      const service = new KanonAnonCredsProofFormatService()
      expect(await service.processPresentation(ctx.agentContext, options)).toBe(verified)
      if (verified) return
      expect(ctx.logger.warn).toHaveBeenCalledWith(`kanon: VER-002 failed: kanon_rev_past_date::${CRED_DEF_ID}`)
      ctx.registered.set(KanonModuleConfig, new KanonModuleConfig({ ...BASE_OPTIONS, authorizationCheck: 'warn' }))
      expect(await service.processPresentation(ctx.agentContext, options)).toBe(true)
    })
  })

  it('auto-selection: stock Credo throws on kanon_nonrev, the Kanon service selects and marks it pending', async () => {
    const { ctx, asked } = holderContext()
    await expect(
      new AnonCredsDidCommProofFormatService().selectCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request) })
    ).rejects.toThrow('Unable to automatically select requested attributes')

    asked.length = 0
    const selected = await new KanonAnonCredsProofFormatService().selectCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(request),
    })
    expect(asked).toEqual(['name'])
    expect(Object.keys(selected.attributes)).toEqual(['name'])
    expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: PENDING_NONREV_VALUE })
  })

  const proposal = { name: 'p', version: '1', nonce: '1', requested_attributes: { name: { name: 'name', restrictions: [{ cred_def_id: CRED_DEF_ID }] } }, requested_predicates: {} }

  it('F56: acceptProposal adds kanon_nonrev with a fresh nonce, so a proposal-started proof can pass VER-002', async () => {
    const { ctx } = holderContext()
    const service = new KanonAnonCredsProofFormatService()
    const accepted = await service.acceptProposal(ctx.agentContext, { proofRecord, proposalAttachment: attachment(proposal), attachmentId: 'req' })
    expect(accepted.attachment.id).toBe('req')
    const request = accepted.attachment.getDataAsJson<AnonCredsProofRequest>()
    expect(request.nonce).toBe('99')
    expect(request.requested_attributes).toEqual({ ...proposal.requested_attributes, kanon_nonrev: { name: 'kanon_nonrev' } })

    const selected = await service.selectCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: accepted.attachment })
    expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: PENDING_NONREV_VALUE })

    const again = await service.acceptProposal(ctx.agentContext, { proofRecord, proposalAttachment: accepted.attachment, attachmentId: 'req' })
    expect(again.attachment.getDataAsJson<AnonCredsProofRequest>().requested_attributes).toEqual(request.requested_attributes)
    const datedProposal = { ...proposal, requested_attributes: { ...proposal.requested_attributes, ...datedReferent(ISSUED) } }
    const undated = await service.acceptProposal(ctx.agentContext, { proofRecord, proposalAttachment: attachment(datedProposal), attachmentId: 'req' })
    expect(undated.attachment.getDataAsJson<AnonCredsProofRequest>().requested_attributes).toEqual(request.requested_attributes)
    const leaky = { ...proposal, requested_attributes: { ...proposal.requested_attributes, other: { name: 'kanon_nonrev' } } }
    await expect(service.acceptProposal(ctx.agentContext, { proofRecord, proposalAttachment: attachment(leaky), attachmentId: 'req' })).rejects.toMatchObject({
      code: 'invalidRequest',
    })
  })

  it('F56: auto-respond compares proposal and request without the injected kanon_nonrev, and still sees a real difference', async () => {
    const { ctx } = holderContext()
    const service = new KanonAnonCredsProofFormatService()
    const request = { ...proposal, nonce: '99', requested_attributes: { ...proposal.requested_attributes, kanon_nonrev: { name: 'kanon_nonrev' } } }
    const both = { proofRecord, proposalAttachment: attachment(proposal), requestAttachment: attachment(request) }
    expect(await new AnonCredsDidCommProofFormatService().shouldAutoRespondToRequest(ctx.agentContext, both)).toBe(false)
    expect(await service.shouldAutoRespondToRequest(ctx.agentContext, both)).toBe(true)
    expect(await service.shouldAutoRespondToProposal(ctx.agentContext, both)).toBe(true)

    const widened = { ...request, requested_attributes: { ...request.requested_attributes, degree: { name: 'degree' } } }
    const differs = { proofRecord, proposalAttachment: attachment(proposal), requestAttachment: attachment(widened) }
    expect(await service.shouldAutoRespondToRequest(ctx.agentContext, differs)).toBe(false)
    expect(await service.shouldAutoRespondToProposal(ctx.agentContext, differs)).toBe(false)
  })

  it('hides kanon_nonrev from getCredentialsForRequest', async () => {
    const { ctx, asked } = holderContext()
    const found = await new KanonAnonCredsProofFormatService().getCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request) })
    expect(Object.keys(found.attributes)).toEqual(['name'])
    expect(asked).toEqual(['name'])
  })
})

describe('KanonProverProvider', () => {
  const pinned = KANON_PINNED_CIRCUITS[0]
  const vkeyHash = pinned.vkeyHash

  function config(revocation: KanonModuleConfigOptions['revocation']): KanonModuleConfig {
    return new KanonModuleConfig({ ...BASE_OPTIONS, revocation })
  }

  function client(onChain = vkeyHash): { c: KanonV2Client; getRevocationVerifier: ReturnType<typeof vi.fn> } {
    const getRevocationVerifier = vi.fn().mockResolvedValue({ circuit: 1, address: '0x1', vkeyHash: onChain, isDev: true })
    return { c: { getRevocationVerifier } as unknown as KanonV2Client, getRevocationVerifier }
  }

  it('needs a prover or an artifact url', async () => {
    await expect(new KanonProverProvider(config(undefined)).proverFor(client().c, 'wyedu', 1)).rejects.toMatchObject({ code: 'noProver' })
  })

  it('checks a configured snarkjs prover against the pinned circuit for the on-chain VKEY_HASH', async () => {
    const prover = new SnarkjsKanonProver({ circuit: pinned, load: vi.fn() })
    const { c, getRevocationVerifier } = client()
    expect(await new KanonProverProvider(config({ prover })).proverFor(c, 'wyedu', 1)).toBe(prover)
    expect(getRevocationVerifier).toHaveBeenCalledWith(1, 'wyedu')
    await expect(new KanonProverProvider(config({ prover })).proverFor(client(`0x${'cd'.repeat(32)}`).c, 'wyedu', 1)).rejects.toMatchObject({
      code: 'artifactMismatch',
    })
    const unpinned = new SnarkjsKanonProver({ circuit: { ...pinned, zkeySha256: '00'.repeat(32) }, load: vi.fn() })
    await expect(new KanonProverProvider(config({ prover: unpinned })).proverFor(client().c, 'wyedu', 1)).rejects.toMatchObject({
      code: 'artifactMismatch',
    })
  })

  async function presentWith(prover: KanonProver): Promise<string> {
    const v = revocationVectors()
    const pr = v.presentation
    const st = subProofStatement(pr.proofRequest, pr.requestedProof, 0)
    const h = v.holders[pr.holderIndex]
    const entry = v.tree.final.livePaths.find((x: { index: number }) => x.index === pr.leafIndex)
    return (
      await createNonRevocationPresentation(prover, await loadKanonPoseidon(), {
        nonce: pr.nonce,
        asOf: BigInt(pr.asOf),
        tagSalt: BigInt(pr.tagSalt),
        credentials: [
          {
            credDefId: v.ids.credDefId,
            attrNames: v.slots.attrNames,
            encodedValues: Object.fromEntries(Object.entries(h.values as Record<string, { encoded: string }>).map(([k, x]) => [k, x.encoded])),
            secret: { lsLo: BigInt(h.lsLo), lsHi: BigInt(h.lsHi), blind: BigInt(h.blind) },
            leafIndex: pr.leafIndex,
            root: BigInt(v.tree.final.root),
            path: entry.pathElements.map(BigInt),
            issuedAt: BigInt(entry.issuedAt),
            revokedAt: BigInt(entry.revokedAt),
            blockTimestamp: 2_100_000_000,
            referents: st.referents,
            revealed: st.revealed.map((r) => r.name),
            predicates: st.predicates,
          },
        ],
      })
    ).encoded
  }

  it('F13: wraps a custom prover and refuses its proof when it does not verify against the pinned vkey', async () => {
    const seen: string[] = []
    const prove = vi.fn(async (input: KanonCircuitInput) => ({ proof: [String(input.lsLo), String(input.lsHi), String(input.blind), '0', '0', '0', '0', '0'], publicSignals: publicSignalsOf(input) }))
    const proofVerifier = vi.fn(async ({ vkey }: { vkey: string }) => {
      seen.push(vkey)
      return false
    })
    const { c, getRevocationVerifier } = client()
    const wrapped = await new KanonProverProvider(config({ prover: { prove }, proofVerifier })).proverFor(c, 'wyedu', 1)
    expect(wrapped).not.toBe(prove)
    expect(getRevocationVerifier).toHaveBeenCalledWith(1, 'wyedu')
    await expect(presentWith(wrapped)).rejects.toMatchObject({ code: 'proofInvalid' })
    expect(prove).toHaveBeenCalledTimes(1)
    expect(seen).toEqual([pinned.vkey])
  })

  it('F13: a prover that claims the pinned circuit but returns junk, or other public signals, is refused', async () => {
    const proofVerifier = vi.fn(async () => false)
    const claims = { circuit: pinned, prove: async (input: KanonCircuitInput) => ({ proof: new Array(8).fill('9'), publicSignals: publicSignalsOf(input) }) }
    await expect(presentWith(await new KanonProverProvider(config({ prover: claims, proofVerifier })).proverFor(client().c, 'wyedu', 1))).rejects.toMatchObject({
      code: 'proofInvalid',
    })
    const accepting = vi.fn(async () => true)
    const lies = { prove: async () => ({ proof: new Array(8).fill('9'), publicSignals: ['1'] }) }
    await expect(presentWith(await new KanonProverProvider(config({ prover: lies, proofVerifier: accepting })).proverFor(client().c, 'wyedu', 1))).rejects.toMatchObject({
      code: 'publicSignalMismatch',
    })
    expect(accepting).not.toHaveBeenCalled()
  })

  it('F13: a custom prover is refused for an on-chain VKEY_HASH the sdk does not pin, and needs a proof verifier', async () => {
    const prover = { prove: vi.fn() }
    await expect(
      new KanonProverProvider(config({ prover, proofVerifier: vi.fn() })).proverFor(client(`0x${'cd'.repeat(32)}`).c, 'wyedu', 1)
    ).rejects.toMatchObject({ code: 'artifactMismatch' })
    expect(prover.prove).not.toHaveBeenCalled()
  })

  ;(HAVE_CIRCUIT_ARTIFACTS ? it : it.skip)('F13: an honest custom prover with a real proof verifier still proves', async () => {
    const snarkjs = new SnarkjsKanonProver({
      circuit: pinned,
      load: nodeFileLoader({ wasm: CIRCUIT_BUILD_DIR + pinned.files.wasm, zkey: CIRCUIT_BUILD_DIR + pinned.files.zkey }),
    })
    const groth16 = snarkjsGroth16()
    const proofVerifier = vi.fn(async ({ vkey, publicSignals, proof }: { vkey: string; publicSignals: readonly string[]; proof: readonly string[] }) =>
      groth16.verify(JSON.parse(vkey), [...publicSignals], toSnarkjsProof(proof))
    )
    const custom = { prove: (input: KanonCircuitInput) => snarkjs.prove(input) }
    const wrapped = await new KanonProverProvider(config({ prover: custom, proofVerifier })).proverFor(client().c, 'wyedu', 1)
    const wire = decodeNonRevocationWire(await presentWith(wrapped))
    expect((wire.entries[0] as NonRevocationProofEntry).proof).toHaveLength(8)
    expect(proofVerifier).toHaveBeenCalledTimes(1)
    await expect(proofVerifier.mock.results[0].value).resolves.toBe(true)
  })

  function fakeFetch(files: Record<string, unknown>): { fetchImpl: KanonFetch; urls: string[] } {
    const urls: string[] = []
    const fetchImpl: KanonFetch = async (url) => {
      urls.push(url)
      const body = files[url]
      return {
        ok: body !== undefined,
        status: body === undefined ? 404 : 200,
        arrayBuffer: async () => (body as Uint8Array).buffer as ArrayBuffer,
      }
    }
    return { fetchImpl, urls }
  }

  function streamingFetch(total: number, headers: Record<string, string> = {}): { fetchImpl: KanonFetch; read: () => number } {
    let read = 0
    const piece = new Uint8Array(1024 * 1024)
    const fetchImpl: KanonFetch = async () => ({
      ok: true,
      status: 200,
      headers: { get: (name: string) => headers[name.toLowerCase()] ?? null },
      body: new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            if (read >= total) return controller.close()
            read += piece.byteLength
            controller.enqueue(piece)
          },
        },
        { highWaterMark: 0 }
      ),
      arrayBuffer: async () => {
        throw new Error('the body must be streamed')
      },
    })
    return { fetchImpl, read: () => read }
  }

  it('F13: stops reading an artifact body at the size cap, and refuses a Content-Length over it unread', async () => {
    const base = 'https://artifacts.example/kanon/v2'
    const huge = streamingFetch(4 * MAX_ARTIFACT_BYTES)
    const prover = await new KanonProverProvider(config({ artifactBaseUrl: base }), huge.fetchImpl).proverFor(client().c, 'wyedu', 1)
    await expect(prover.prove({} as never)).rejects.toMatchObject({ code: 'artifactTooLarge' })
    expect(huge.read()).toBeLessThanOrEqual(2 * (MAX_ARTIFACT_BYTES + 1024 * 1024))

    const declared = streamingFetch(1, { 'content-length': String(MAX_ARTIFACT_BYTES + 1) })
    const p2 = await new KanonProverProvider(config({ artifactBaseUrl: base }), declared.fetchImpl).proverFor(client().c, 'wyedu', 1)
    await expect(p2.prove({} as never)).rejects.toMatchObject({ code: 'artifactTooLarge' })
    expect(declared.read()).toBe(0)
  })

  it('refuses a chain whose VKEY_HASH the sdk does not pin', async () => {
    const base = 'https://artifacts.example/kanon/v2'
    await expect(
      new KanonProverProvider(config({ artifactBaseUrl: base }), fakeFetch({}).fetchImpl).proverFor(client(`0x${'cd'.repeat(32)}`).c, 'wyedu', 1)
    ).rejects.toMatchObject({ code: 'artifactMismatch' })
  })

  it('crypto-1: ignores a host manifest that vouches for hostile artifacts and checks them against the pinned hashes', async () => {
    const base = 'https://artifacts.example/kanon/v2'
    const evilZkey = new Uint8Array([4, 5, 6])
    const evilWasm = new Uint8Array([1, 2, 3])
    const host = fakeFetch({
      [`${base}/manifest.json`]: { vkeyHash, zkeySha256: sha256(evilZkey).slice(2), wasmSha256: sha256(evilWasm).slice(2), files: pinned.files },
      [`${base}/${pinned.files.wasm}`]: evilWasm,
      [`${base}/${pinned.files.zkey}`]: evilZkey,
    })
    const prover = await new KanonProverProvider(config({ artifactBaseUrl: `${base}/` }), host.fetchImpl).proverFor(client().c, 'wyedu', 1)
    expect(prover).toBeInstanceOf(SnarkjsKanonProver)
    expect((prover as SnarkjsKanonProver).circuit).toBe(pinned)
    await expect(prover.prove({} as never)).rejects.toMatchObject({ code: 'artifactMismatch' })
    expect(host.urls).toEqual([`${base}/${pinned.files.wasm}`, `${base}/${pinned.files.zkey}`])
  })
})

class MemoryRecord {
  public constructor(
    public readonly id: string,
    public content: Record<string, unknown>,
    public tags: Record<string, unknown>
  ) {}

  public setTags(tags: Record<string, unknown>): void {
    this.tags = { ...tags }
  }

  public copy(): MemoryRecord {
    return new MemoryRecord(this.id, structuredClone(this.content), { ...this.tags })
  }
}

class MemoryGenericRecords {
  public readonly records = new Map<string, MemoryRecord>()
  private next = 0

  public async save({ content, tags }: { content: Record<string, unknown>; tags: Record<string, unknown> }): Promise<MemoryRecord> {
    const record = new MemoryRecord(`r${this.next++}`, structuredClone(content), { ...tags })
    this.records.set(record.id, record)
    return record.copy()
  }

  public async findById(id: string): Promise<MemoryRecord | null> {
    return this.records.get(id)?.copy() ?? null
  }

  public async update(record: MemoryRecord): Promise<void> {
    if (!this.records.has(record.id)) throw new Error('missing')
    this.records.set(record.id, record.copy())
  }

  public async deleteById(id: string): Promise<void> {
    this.records.delete(id)
  }

  public async findAllByQuery(query: Record<string, string>): Promise<MemoryRecord[]> {
    return [...this.records.values()].filter((r) => Object.entries(query).every(([k, v]) => r.tags[k] === v)).map((r) => r.copy())
  }
}

describe('KanonRevocationSyncService', () => {
  let poseidon: KanonPoseidon
  let zeros: bigint[]

  beforeAll(async () => {
    poseidon = await loadKanonPoseidon()
    zeros = zeroHashes(poseidon)
  })

  function tree({ leaves, revoked = {} }: { leaves: bigint[]; revoked?: Record<number, number> }): RevocationChunk {
    const pad = (values: bigint[]): bigint[] => [...values, ...new Array<bigint>(CHUNK_SIZE - values.length).fill(0n)]
    const times = leaves.map((l, i) => (l === 0n ? 0n : BigInt(ISSUED) + ((revoked[i] === undefined ? LIVE : BigInt(revoked[i])) << 64n)))
    const chunk: RevocationChunk = { chunkIndex: 0, leaves: pad(leaves), times: pad(times), upperSiblings: zeros.slice(8, 24), root: 0n, revEpoch: 0, nextIndex: leaves.length }
    chunk.root = rootFromPath(poseidon, 0, poseidon.entry(chunk.leaves[0], chunk.times[0]), pathFromChunk(poseidon, 0, chunk))
    return chunk
  }

  function rootOf(synced: SyncedCredential, index: number, leaf: bigint): bigint {
    return rootFromPath(poseidon, index, poseidon.entry(leaf, synced.issuedAt + (synced.revokedAt << 64n)), synced.path)
  }

  function setup(chain: { leaves: bigint[]; revoked?: Record<number, number>; logs: { index: number; leaf: bigint }[] }): {
    ctx: ReturnType<typeof fakeContext>
    sync: KanonRevocationSyncService
    store: MemoryGenericRecords
    client: Record<string, ReturnType<typeof vi.fn>>
  } {
    const chunk = tree(chain)
    const client = {
      getLatestBlock: vi.fn(async () => ({ number: 12_000, timestamp: Math.floor(Date.now() / 1000) })),
      findLeafInserted: vi.fn(async (_id: string, from: number, to: number) =>
        chain.logs.filter(() => from <= 11_000 && 11_000 <= to).map((l) => ({ ...l, blockNumber: 11_000, txHash: '0x' }))
      ),
      getRevocationEntry: vi.fn(),
      getRevocationRegistryState: vi.fn().mockResolvedValue({ exists: true, circuit: 1, nextIndex: chunk.nextIndex, revokedCount: 0, revEpoch: 0, revEpochStartedAt: 0, createdAt: 0, root: chunk.root }),
      getRevocationChunk: vi.fn().mockResolvedValue(chunk),
    }
    const ctx = fakeContext(client as unknown as Partial<KanonV2Client>)
    const store = new MemoryGenericRecords()
    ctx.registered.set(GenericRecordsApi, store)
    return { ctx, sync: new KanonRevocationSyncService(ctx.service), store, client }
  }

  async function storeRecord(ctx: ReturnType<typeof fakeContext>, extra: Partial<KanonRevocationRecordContent>): Promise<void> {
    await saveRevocationRecord(ctx.agentContext, {
      version: KANON_REVOCATION_RECORD_VERSION,
      credDefId: CRED_DEF_ID,
      linkSecretId: 'ls',
      blind: '1',
      commitment: '2',
      requestNonce: '3',
      startBlock: 100,
      state: 'activating',
      credentialId: 'cred-1',
      storedAt: Date.now(),
      leaf: '777',
      ...extra,
    })
  }

  it('activates from LeafInserted in 5000 block pages, then syncs a path that hashes to the root', async () => {
    const { ctx, sync, client } = setup({ leaves: [5n, 777n, 9n], logs: [{ index: 1, leaf: 777n }] })
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1, syncedBlock: 12_000 })
    const pages = client.findLeafInserted.mock.calls.map((c) => [c[1], c[2]])
    expect(pages[0]).toEqual([100, 5099])
    expect(pages.every(([from, to]) => (to as number) - (from as number) < 5000)).toBe(true)
    expect(client.getRevocationEntry).not.toHaveBeenCalled()
    expect(client.getRevocationChunk).toHaveBeenCalledWith(CRED_DEF_ID, 0)

    const { synced, record } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(record.content.circuit).toBe(1)
    expect(rootOf(synced, 1, 777n)).toBe(synced.root)
  })

  it('stays activating and moves its checkpoint, then fails after an hour', async () => {
    const { ctx, sync, store } = setup({ leaves: [5n], logs: [] })
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'activating' })
    expect([...store.records.values()][0].content.startBlock).toBe(11_990)
    await expect(sync.proofMaterial(ctx.agentContext, 'cred-1')).rejects.toMatchObject({ code: 'credential_activating' })

    const old = setup({ leaves: [5n], logs: [] })
    await storeRecord(old.ctx, { storedAt: Date.now() - ACTIVATION_TIMEOUT_MS - 1 })
    expect(await old.sync.refresh(old.ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringMatching(/^revocation registration failed/) })
  })

  it('keeps a revoked credential with its dates, syncs it on every refreshAll, and still hands out its path', async () => {
    const { ctx, sync, client } = setup({ leaves: [5n, 777n], revoked: { 1: REVOKED }, logs: [{ index: 1, leaf: 777n }] })
    await storeRecord(ctx, {})
    const revoked = { state: 'revoked', leafIndex: 1, issuedAt: ISSUED, revokedAt: REVOKED }
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject(revoked)
    client.getRevocationChunk.mockClear()
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([expect.objectContaining(revoked)])
    expect(client.getRevocationChunk).toHaveBeenCalledTimes(1)
    expect(await sync.status(ctx.agentContext, 'cred-1')).toMatchObject(revoked)
    const { synced } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(synced).toMatchObject({ revoked: true, issuedAt: BigInt(ISSUED), revokedAt: BigInt(REVOKED) })
    expect(rootOf(synced, 1, 777n)).toBe(synced.root)
  })

  it('acceptRequest answers a credential the sync right before the proof finds revoked with the problem report', async () => {
    const { ctx, sync } = setup({ leaves: [5n, 777n], revoked: { 1: REVOKED }, logs: [{ index: 1, leaf: 777n }] })
    await storeRecord(ctx, { attrNames: ['name'], encodedValues: { name: '11' } })
    ctx.registered.set(AnonCredsLinkSecretRepository, { getByLinkSecretId: async () => ({ linkSecretId: 'ls', value: '123456789' }) })
    const client = (await ctx.service.client()) as unknown as Record<string, unknown>
    client.getRevocationOf = async () => ({ status: 'APPROVED', revRegId: 'r' })
    const inner = { createProof: vi.fn() }
    const holder = new KanonWrappedAnonCredsHolderService(inner as never, ctx.service, sync, { proverFor: vi.fn() } as never)
    // Stock createProof first fetches schemas and cred defs from the registry, which this test does not serve.
    const stockCreateProof = vi
      .spyOn(AnonCredsDidCommProofFormatService.prototype as never as { createProof: (...a: unknown[]) => Promise<unknown> }, 'createProof')
      .mockImplementation(async (agentContext: unknown, proofRequest: unknown, selectedCredentials: unknown) =>
        holder.createProof(agentContext as never, { proofRequest, selectedCredentials, schemas: {}, credentialDefinitions: {}, revocationRegistries: {} } as never)
      )
    const request = { name: 'p', version: '1', nonce: '42', requested_attributes: { name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } }, requested_predicates: {} }
    const selected = { attributes: { name: { credentialId: 'cred-1', revealed: true, credentialInfo: { credentialDefinitionId: CRED_DEF_ID } } }, predicates: {}, selfAttestedAttributes: {} }
    try {
      const e = await new KanonAnonCredsProofFormatService()
        .acceptRequest(ctx.agentContext, {
          proofRecord: {} as DidCommProofExchangeRecord,
          requestAttachment: attachment(request),
          attachmentId: 'presentation',
          proofFormats: { anoncreds: selected as never },
        })
        .catch((x: unknown) => x)
      expectRevokedProblemReport(e, ctx, `the ${CRED_DEF_ID} credential was revoked at ${REVOKED}`)
      expect(e).toMatchObject({ revokedAt: BigInt(REVOKED) })
      expect(stockCreateProof).toHaveBeenCalledTimes(1)
      expect(inner.createProof).not.toHaveBeenCalled()
    } finally {
      stockCreateProof.mockRestore()
    }
  })

  it('fails when the logged index holds another leaf', async () => {
    const { ctx, sync } = setup({ leaves: [5n, 6n], logs: [{ index: 1, leaf: 777n }] })
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringContaining('leaf at index 1') })
  })

  interface LiveChain {
    leaves: bigint[]
    revoked?: Record<number, number>
    logs: { index: number; leaf: bigint; blockNumber: number }[]
    head?: number
  }

  function liveSetup(chain: LiveChain): ReturnType<typeof setup> {
    const now = (): number => Math.floor(Date.now() / 1000)
    const client = {
      getLatestBlock: vi.fn(async () => ({ number: chain.head ?? 12_000, timestamp: now() })),
      findLeafInserted: vi.fn(async (_id: string, from: number, to: number) =>
        chain.logs.filter((l) => from <= l.blockNumber && l.blockNumber <= to).map((l) => ({ ...l, txHash: '0x' }))
      ),
      getRevocationEntry: vi.fn(async () => {
        throw new Error('entryAt names the exact index to the RPC')
      }),
      getRevocationRegistryState: vi.fn(async () => {
        const chunk = tree(chain)
        return { exists: true, circuit: 1, nextIndex: chunk.nextIndex, revokedCount: 0, revEpoch: 0, revEpochStartedAt: 0, createdAt: 0, root: chunk.root }
      }),
      getRevocationChunk: vi.fn(async () => tree(chain)),
    }
    const ctx = fakeContext(client as unknown as Partial<KanonV2Client>)
    const store = new MemoryGenericRecords()
    ctx.registered.set(GenericRecordsApi, store)
    return { ctx, sync: new KanonRevocationSyncService(ctx.service), store, client }
  }

  function stored(store: MemoryGenericRecords): KanonRevocationRecordContent {
    return [...store.records.values()][0].content as unknown as KanonRevocationRecordContent
  }

  it('F53: a credential failed by the 1 hour timeout goes active once its leaf is mined, through refreshAll', async () => {
    const chain: LiveChain = { leaves: [5n], logs: [] }
    const { ctx, sync, store } = liveSetup(chain)
    await storeRecord(ctx, { storedAt: Date.now() - ACTIVATION_TIMEOUT_MS - 1 })
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringMatching(/within 60 minutes/) })
    await expect(sync.proofMaterial(ctx.agentContext, 'cred-1')).rejects.toMatchObject({ code: 'credential_failed' })
    expect(stored(store).startBlock).toBe(11_990)

    chain.head = 12_500
    chain.leaves = [5n, 777n]
    chain.logs = [{ index: 1, leaf: 777n, blockNumber: 12_300 }]
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([expect.objectContaining({ state: 'active', leafIndex: 1 })])
    expect(stored(store).error).toBeUndefined()
    const { synced } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(rootOf(synced, 1, 777n)).toBe(synced.root)
  })

  it('F53: the checkpoint never moves past the head the log scan really reached', async () => {
    const chain: LiveChain = { leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 1_500 }], head: 1_400 }
    const { ctx, sync, client } = liveSetup(chain)
    client.getLatestBlock.mockImplementationOnce(async () => ({ number: 2_000, timestamp: Math.floor(Date.now() / 1000) }))
    await storeRecord(ctx, {})
    let status = await sync.refresh(ctx.agentContext, 'cred-1')
    for (let i = 0; i < 3 && status?.state !== 'active'; i++) status = await sync.refresh(ctx.agentContext, 'cred-1')
    expect(status).toMatchObject({ state: 'active', leafIndex: 1 })
  })

  it('F73: one lying sync that shows a revoke date does not stick, the next honest read makes it active again', async () => {
    const chain: LiveChain = { leaves: [5n, 777n, 9n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, store } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1 })

    chain.revoked = { 1: REVOKED }
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'revoked', revokedAt: REVOKED })
    chain.revoked = {}
    const { record } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(record.content).toMatchObject({ state: 'active', leafIndex: 1 })
    expect(stored(store).revokedAt).toBeUndefined()
  })

  it('returns a stale RPC head as syncError and keeps the stored state, the next fresh sync clears it', async () => {
    const chain: LiveChain = { leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, store, client } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1, syncedBlock: 12_000 })
    const before = structuredClone(stored(store))

    chain.head = 12_100
    client.getLatestBlock.mockImplementation(async () => ({ number: 12_100, timestamp: Math.floor(Date.now() / 1000) - 120 }))
    const stale = await sync.refresh(ctx.agentContext, 'cred-1')
    expect(stale).toEqual({ ...(await sync.status(ctx.agentContext, 'cred-1')), syncError: { code: 'staleHead', message: expect.stringContaining('the Kanon RPC is behind') } })
    expect(stale).toMatchObject({ state: 'active', syncedBlock: 12_000 })
    expect(stored(store)).toEqual(before)
    expect(await sync.status(ctx.agentContext, 'cred-1')).not.toHaveProperty('syncError')

    client.getLatestBlock.mockImplementation(async () => ({ number: 12_100, timestamp: Math.floor(Date.now() / 1000) }))
    const fresh = await sync.refresh(ctx.agentContext, 'cred-1')
    expect(fresh).toMatchObject({ state: 'active', syncedBlock: 12_100 })
    expect(fresh).not.toHaveProperty('syncError')
  })

  it('F73: a forged LeafInserted that pinned a wrong index is dropped, and activation runs again from the request block', async () => {
    const chain: LiveChain = { leaves: [5n, 777n, 9n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, client } = liveSetup(chain)
    await storeRecord(ctx, { issuedStartBlock: 50 })
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1 })

    chain.leaves = [5n, 6n, 9n, 777n]
    chain.logs = [{ index: 3, leaf: 777n, blockNumber: 11_000 }]
    client.findLeafInserted.mockClear()
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 3 })
    expect(client.findLeafInserted.mock.calls[0][1]).toBe(50)
    const { synced } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(rootOf(synced, 3, 777n)).toBe(synced.root)
  })

  it('F73: activation skips a forged log whose slot is empty or holds another leaf when the real log is also there', async () => {
    const chain: LiveChain = {
      leaves: [5n, 0n, 6n, 777n],
      logs: [
        { index: 1, leaf: 777n, blockNumber: 10_000 },
        { index: 2, leaf: 777n, blockNumber: 10_500 },
        { index: 3, leaf: 777n, blockNumber: 11_000 },
      ],
    }
    const { ctx, sync } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 3 })
  })

  it('takes the circuit from the registryOf read checked against the chunk, on every sync', async () => {
    const chain: LiveChain = { leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, store, client } = liveSetup(chain)
    const honest = client.getRevocationRegistryState.getMockImplementation() as (...args: unknown[]) => Promise<Record<string, unknown>>
    client.getRevocationRegistryState.mockImplementationOnce(async (...args: unknown[]) => ({ ...(await honest(...args)), circuit: 7 }))
    await storeRecord(ctx, {})
    await sync.refresh(ctx.agentContext, 'cred-1')
    expect(stored(store).circuit).toBe(7)
    await sync.refresh(ctx.agentContext, 'cred-1')
    expect(stored(store).circuit).toBe(1)
    expect(client.getRevocationRegistryState.mock.calls.every((c) => (c[1] as { number: number }).number === 12_000)).toBe(true)
  })

  it('F73: a credential failed on a leaf mismatch at activation recovers once the RPC answers honestly', async () => {
    const chain: LiveChain = { leaves: [5n, 6n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringContaining('leaf at index 1') })

    chain.leaves = [5n, 6n, 777n]
    chain.logs = [{ index: 2, leaf: 777n, blockNumber: 11_000 }]
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 2 })
  })

  it('F53: a credential that failed before it had a leaf stays failed and is never read', async () => {
    const { ctx, sync, client } = liveSetup({ leaves: [5n], logs: [] })
    await storeRecord(ctx, { state: 'failed', leaf: undefined, error: 'credDefMismatch' })
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([])
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: 'credDefMismatch' })
    expect(client.getLatestBlock).not.toHaveBeenCalled()
  })

  it('F53: deleting the credential deletes its KNR-2 record, so it is never synced again', async () => {
    const { ctx, sync, store, client } = liveSetup({ leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] })
    await storeRecord(ctx, {})
    const inner = { deleteCredential: vi.fn(async () => undefined) }
    const holder = new KanonWrappedAnonCredsHolderService(inner as never, ctx.service, sync, {} as never)
    await holder.deleteCredential(ctx.agentContext, 'cred-1')
    expect(inner.deleteCredential).toHaveBeenCalledWith(ctx.agentContext, 'cred-1')
    expect(store.records.size).toBe(0)
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([])
    expect(client.getLatestBlock).not.toHaveBeenCalled()
  })

  it('calls a credential with no record unbound', async () => {
    const { ctx, sync } = setup({ leaves: [], logs: [] })
    expect(await sync.status(ctx.agentContext, 'nope')).toBeNull()
    await expect(sync.proofMaterial(ctx.agentContext, 'nope')).rejects.toMatchObject({ code: 'unbound' })
  })
})

describe('KanonWrappedAnonCredsHolderService.createProof (F9)', () => {
  const ORG_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
  const ORG_B = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
  const credDefIn = (vdr: string, org: string, uuid: string): string => `did:kanon:${vdr}:org:${org}/anoncreds/v0/CLAIM_DEF/${uuid}`

  interface Held {
    id: string
    circuit: number
    revokedAt?: number
  }

  async function prove(
    credDefs: Held[],
    { asOf, shareRevoked }: { asOf?: number; shareRevoked?: string[] } = {}
  ): Promise<{
    wire: ReturnType<typeof decodeNonRevocationWire>
    inputs: Map<string, KanonCircuitInput[]>
    proverFor: ReturnType<typeof vi.fn>
  }> {
    const inputs = new Map<string, KanonCircuitInput[]>()
    const provers = new Map<string, KanonProver>()
    const proverFor = vi.fn(async (_client: unknown, vdr: string, circuit: number) => {
      const key = `${vdr}:${circuit}`
      let p = provers.get(key)
      if (p === undefined) {
        p = {
          prove: async (input) => {
            inputs.set(key, [...(inputs.get(key) ?? []), input])
            return { proof: new Array(8).fill(String(circuit)), publicSignals: publicSignalsOf(input) }
          },
        }
        provers.set(key, p)
      }
      return p
    })
    const byCredential = new Map(credDefs.map((d, i) => [`cred-${i}`, d]))
    const sync = {
      proofMaterial: async (_ctx: unknown, credentialId: string) => ({
        record: {
          content: {
            circuit: (byCredential.get(credentialId) as Held).circuit,
            linkSecretId: 'ls',
            blind: '7',
            leafIndex: 0,
            attrNames: ['name'],
            encodedValues: { name: '11' },
          },
        },
        synced: {
          root: 1n,
          path: new Array(24).fill(0n),
          issuedAt: BigInt(ISSUED),
          revokedAt: BigInt((byCredential.get(credentialId) as Held).revokedAt ?? LIVE),
          blockTimestamp: REVOKED + 100,
        },
      }),
    }
    const ctx = fakeContext({ getRevocationOf: async () => ({ status: 'APPROVED', revRegId: 'r' }) } as unknown as Partial<KanonV2Client>)
    ctx.registered.set(AnonCredsLinkSecretRepository, { getByLinkSecretId: async () => ({ linkSecretId: 'ls', value: '123456789' }) })
    const inner = { createProof: vi.fn(async (_ctx: unknown, o: { selectedCredentials: { selfAttestedAttributes: Record<string, string> } }) => o) }
    const holder = new KanonWrappedAnonCredsHolderService(inner as never, ctx.service, sync as never, { proverFor } as never)
    const attributes = Object.fromEntries(
      credDefs.map((d, i) => [`a${i}`, { credentialId: `cred-${i}`, revealed: true, credentialInfo: { credentialDefinitionId: d.id } }])
    )
    const proofRequest = {
      name: 'p',
      version: '1',
      nonce: '5',
      requested_attributes: { ...Object.fromEntries(credDefs.map((_d, i) => [`a${i}`, { name: 'name' }])), ...(asOf === undefined ? { kanon_nonrev: { name: 'kanon_nonrev' } } : datedReferent(asOf)) },
      requested_predicates: {},
    }
    const out = (await holder.createProof(ctx.agentContext, {
      proofRequest,
      selectedCredentials: { attributes, predicates: {}, selfAttestedAttributes: {}, shareRevoked },
    } as never)) as unknown as { selectedCredentials: { selfAttestedAttributes: Record<string, string> } }
    expect(out.selectedCredentials).not.toHaveProperty('shareRevoked')
    return { wire: decodeNonRevocationWire(out.selectedCredentials.selfAttestedAttributes.kanon_nonrev), inputs, proverFor }
  }

  it.each([
    ['two VDRs', [{ id: credDefIn('wyedu', ORG_A, '1c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 1 }, { id: credDefIn('ncedu', ORG_B, '2c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 1 }]],
    ['two circuits in one VDR', [{ id: credDefIn('wyedu', ORG_A, '1c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 1 }, { id: credDefIn('wyedu', ORG_A, '3c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 2 }]],
  ])('proves %s in one presentation, each entry with its own tree prover and one shared tag', async (_name, credDefs) => {
    const { wire, inputs, proverFor } = await prove(credDefs)
    const keys = credDefs.map((d) => `${(parseKanonObjectId(d.id) as { vdr: string }).vdr}:${d.circuit}`)
    expect(proverFor.mock.calls.map((c) => `${c[1]}:${c[2]}`)).toEqual(keys)
    expect(wire.entries.map((e) => e.credDefId)).toEqual(credDefs.map((d) => d.id))
    credDefs.forEach((d, i) => {
      const seen = inputs.get(keys[i]) as KanonCircuitInput[]
      expect(seen).toHaveLength(1)
      expect(seen[0].credDefFelt).toBe(credDefFeltOf(d.id))
      expect(seen[0].asOf).toBe(NOW)
      expect((wire.entries[i] as NonRevocationProofEntry).proof).toEqual(new Array(8).fill(String(d.circuit)))
      expect(String(seen[0].tagSalt)).toBe(wire.tagSalt)
      expect(String(seen[0].presentationTag)).toBe(wire.presentationTag)
    })
  })

  const LIVE_CRED: Held = { id: credDefIn('wyedu', ORG_A, '1c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 2 }
  const REVOKED_CRED: Held = { id: credDefIn('wyedu', ORG_B, '2c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 2, revokedAt: REVOKED }

  it('proves a past date for a live and a revoked credential, with nothing about the date in the value', async () => {
    const { wire, inputs } = await prove([LIVE_CRED, REVOKED_CRED], { asOf: REVOKED - 1 })
    expect(inputs.get('wyedu:2')?.map((i) => [i.asOf, i.issuedAt, i.revokedAt])).toEqual([
      [BigInt(REVOKED - 1), BigInt(ISSUED), LIVE],
      [BigInt(REVOKED - 1), BigInt(ISSUED), BigInt(REVOKED)],
    ])
    expect(Object.keys(wire).sort()).toEqual(['entries', 'presentationTag', 'tagSalt', 'v'])
    expect(wire.entries.every((e) => !('revoked' in e))).toBe(true)
  })

  it.each([
    ['credential_revoked', REVOKED],
    ['not_issued_yet', ISSUED - 1],
    ['as_of_in_future', REVOKED + 100],
  ])('refuses a past date with %s, shareRevoked or not', async (code, asOf) => {
    const held = code === 'as_of_in_future' ? LIVE_CRED : REVOKED_CRED
    await expect(prove([held], { asOf })).rejects.toMatchObject({ code })
    await expect(prove([held], { asOf, shareRevoked: ['cred-0'] })).rejects.toMatchObject({ code })
  })

  it('shares a revoked credential only when the person named it, and still proves the others', async () => {
    await expect(prove([LIVE_CRED, REVOKED_CRED])).rejects.toMatchObject({ code: 'credential_revoked', revokedAt: BigInt(REVOKED) })
    await expect(prove([LIVE_CRED, REVOKED_CRED], { shareRevoked: ['cred-0'] })).rejects.toMatchObject({ code: 'credential_revoked' })
    const { wire, inputs } = await prove([LIVE_CRED, REVOKED_CRED], { shareRevoked: ['cred-0', 'cred-1'] })
    expect(inputs.get('wyedu:2')).toHaveLength(1)
    expect(wire.entries).toEqual([expect.objectContaining({ credDefId: LIVE_CRED.id, root: '1' }), { credDefId: REVOKED_CRED.id, referents: ['a1'], revoked: true }])
  })
})

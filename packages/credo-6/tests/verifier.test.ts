import type { AnonCredsVerifierService, VerifyProofOptions, VerifyW3cPresentationOptions } from '@credo-ts/anoncreds'

import type { KanonV2Client } from '@veridid/kanon-sdk/v2'

import {
  type CredDefAuthorizationWithVdr,
  KanonV2Error,
  attributeSlots,
  encodeNonRevocationWire,
  loadKanonPoseidon,
  revealStatement,
} from '@veridid/kanon-sdk/v2'

import { KanonWrappedAnonCredsVerifierService } from '../src/anoncreds'
import type { KanonModuleConfigOptions } from '../src/KanonModuleConfig'

import { CRED_DEF_ID, REV_REG_ID, SCHEMA_ID, fakeContext as baseFakeContext } from './helpers'

const notRevocable = { status: 'APPROVED', revRegId: null }

function freshHead(lagSeconds = 0): { number: number; timestamp: number; endpoint: number } {
  return { number: 42, timestamp: Math.floor(Date.now() / 1000) - lagSeconds, endpoint: 0 }
}

function fakeContext(client: Partial<KanonV2Client>, options: Partial<KanonModuleConfigOptions> = {}): ReturnType<typeof baseFakeContext> {
  return baseFakeContext(
    {
      getRevocationOf: vi.fn().mockResolvedValue(notRevocable),
      getLatestBlock: vi.fn(async () => freshHead()),
      getCredDefSchemaId: vi.fn().mockResolvedValue(SCHEMA_ID),
      ...client,
    },
    options
  )
}

const OTHER_CRED_DEF = 'did:kanon:wyedu:org:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/anoncreds/v0/CLAIM_DEF/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const INDY_CRED_DEF = 'did:indy:sovrin:Th7MpTaRZVRYnPiabds81Y/anoncreds/v0/CLAIM_DEF/1/default'
const INDY_SCHEMA = 'did:indy:sovrin:Th7MpTaRZVRYnPiabds81Y/anoncreds/v0/SCHEMA/Diploma/1.0'

const ok: CredDefAuthorizationWithVdr = {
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

function proofOptions(credDefIds: string[]): VerifyProofOptions {
  return {
    proofRequest: { name: 'p', version: '1', nonce: '1', requested_attributes: {}, requested_predicates: {} },
    proof: {
      requested_proof: { revealed_attrs: {}, self_attested_attrs: {}, unrevealed_attrs: {}, predicates: {} },
      proof: {},
      identifiers: credDefIds.map((id) => ({ schema_id: id.startsWith('did:kanon:') ? SCHEMA_ID : INDY_SCHEMA, cred_def_id: id })),
    },
    schemas: {},
    credentialDefinitions: Object.fromEntries(credDefIds.map((id) => [id, {}])),
    revocationRegistries: {},
  } as unknown as VerifyProofOptions
}

function inner(result: boolean): AnonCredsVerifierService & { verifyProof: ReturnType<typeof vi.fn> } {
  return { verifyProof: vi.fn().mockResolvedValue(result), verifyW3cPresentation: vi.fn().mockResolvedValue(result) }
}

describe('KanonWrappedAnonCredsVerifierService (VER-001)', () => {
  it('returns false without a chain read when the AnonCreds check fails', async () => {
    const getCredDefAuthorization = vi.fn()
    const { agentContext, service } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(false), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(false)
    expect(getCredDefAuthorization).not.toHaveBeenCalled()
  })

  it('accepts when every kanon cred def is authorized and its VDR active', async () => {
    const getCredDefAuthorization = vi.fn().mockResolvedValue(ok)
    const { agentContext, service } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID, OTHER_CRED_DEF]))).toBe(true)
    expect(getCredDefAuthorization).toHaveBeenCalledTimes(2)
  })

  it('reads the chain on every verification', async () => {
    const getCredDefAuthorization = vi.fn().mockResolvedValueOnce(ok).mockResolvedValueOnce({ ...ok, authorized: false, issuerOrg: 'REVOKED' })
    const { agentContext, service } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(true)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(false)
  })

  it.each([
    ['unauthorized', { ...ok, authorized: false, schema: 'REVOKED' }],
    ['issuer DID not approved (D3)', { ...ok, authorized: false, did: 'PENDING' }],
    ['issuer DID pending even if the chain said authorized', { ...ok, did: 'PENDING' }],
    ['VDR inactive', { ...ok, vdrActive: false }],
    ['read error', { error: 'notFound', message: 'CredDefNotFound' }],
    ['internal error', { error: 'internalError', message: 'boom' }],
  ])('rejects by default on %s', async (_name, auth) => {
    const { agentContext, service, logger } = fakeContext({ getCredDefAuthorization: vi.fn().mockResolvedValue(auth) })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('VER-001 failed'))
  })

  it('accepts a SUSPENDED issuer org and DID, since their past credentials stay valid', async () => {
    const auth = { ...ok, issuerOrg: 'SUSPENDED', did: 'SUSPENDED', schemaOwnerOrg: 'SUSPENDED' }
    const { agentContext, service } = fakeContext({ getCredDefAuthorization: vi.fn().mockResolvedValue(auth) })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(true)
  })

  it('accepts an ARCHIVED issuer DID and names the did layer in the failure', async () => {
    const getCredDefAuthorization = vi.fn().mockResolvedValueOnce({ ...ok, did: 'ARCHIVED' }).mockResolvedValueOnce({ ...ok, authorized: false, did: 'REVOKED' })
    const { agentContext, service, logger } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(true)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('did REVOKED'))
  })

  it('rejects when one of several cred defs fails', async () => {
    const getCredDefAuthorization = vi.fn(async (id: string) => (id === OTHER_CRED_DEF ? { ...ok, authorized: false } : ok))
    const { agentContext, service } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID, OTHER_CRED_DEF]))).toBe(false)
  })

  it('rejects when the chain cannot be reached', async () => {
    const { agentContext, service } = fakeContext({})
    vi.spyOn(service, 'client').mockRejectedValue(new KanonV2Error('rpcUnavailable', 'down'))
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(false)
  })

  it('rejects a 31 s old head for a non-revocable cred def without reading its authorization (F5)', async () => {
    const getCredDefAuthorization = vi.fn().mockResolvedValue(ok)
    const { agentContext, service, logger } = fakeContext({ getCredDefAuthorization, getLatestBlock: vi.fn(async () => freshHead(31)) })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('VER-001 failed: rpc head 42 is 3'))
    expect(getCredDefAuthorization).not.toHaveBeenCalled()
  })

  it('reads authorization at the head it checked, so the read is pinned to that block and rpc url (F5)', async () => {
    const getCredDefAuthorization = vi.fn().mockResolvedValue(ok)
    const { agentContext, service } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(true)
    expect(getCredDefAuthorization).toHaveBeenCalledWith(CRED_DEF_ID, expect.objectContaining({ number: 42, endpoint: 0 }))
  })

  it('rejects a did:kanon id that is not a v2 CLAIM_DEF id', async () => {
    const getCredDefAuthorization = vi.fn()
    const { agentContext, service } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    const v1 = `did:kanon:org:0x${'ab'.repeat(32)}/anoncreds/v0/CLAIM_DEF/Diploma/default`
    expect(await verifier.verifyProof(agentContext, proofOptions([v1]))).toBe(false)
    expect(getCredDefAuthorization).not.toHaveBeenCalled()
  })

  it('leaves other methods alone', async () => {
    const getCredDefAuthorization = vi.fn()
    const { agentContext, service } = fakeContext({ getCredDefAuthorization })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([INDY_CRED_DEF]))).toBe(true)
    expect(getCredDefAuthorization).not.toHaveBeenCalled()
  })

  it('only warns when authorizationCheck is warn', async () => {
    const { agentContext, service, logger } = fakeContext(
      { getCredDefAuthorization: vi.fn().mockResolvedValue({ ...ok, authorized: false }) },
      { authorizationCheck: 'warn' }
    )
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, proofOptions([CRED_DEF_ID]))).toBe(true)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining("accepted because authorizationCheck is 'warn'"))
  })

  it('applies the same check to W3C presentations', async () => {
    const { agentContext, service } = fakeContext({ getCredDefAuthorization: vi.fn().mockResolvedValue({ ...ok, authorized: false }) })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    const options = { credentialDefinitions: { [CRED_DEF_ID]: {} } } as unknown as VerifyW3cPresentationOptions
    expect(await verifier.verifyW3cPresentation(agentContext, options)).toBe(false)
  })
})

describe('KanonWrappedAnonCredsVerifierService (VER-002)', () => {
  const attrNames = ['name', 'degree', 'age']
  const revocable = { status: 'APPROVED', revRegId: REV_REG_ID }
  const nonce = '123456789012345678901'
  const proofWords = ['1', '2', '3', '4', '5', '6', '7', '8']

  function request(withReferent: boolean, name = 'kanon_nonrev'): VerifyProofOptions['proofRequest'] {
    return {
      name: 'p',
      version: '1',
      nonce,
      requested_attributes: {
        name: { name: 'name', restrictions: [{ cred_def_id: CRED_DEF_ID }] },
        ...(withReferent ? { kanon_nonrev: { name } } : {}),
      },
      requested_predicates: { adult: { name: 'age', p_type: '>=', p_value: 18, restrictions: [{ cred_def_id: CRED_DEF_ID }] } },
    } as unknown as VerifyProofOptions['proofRequest']
  }

  function wire(referents: string[], tag = '77'): string {
    return encodeNonRevocationWire({ v: 2, tagSalt: '5', presentationTag: tag, entries: [{ credDefId: CRED_DEF_ID, referents, root: '9', proof: proofWords }] })
  }

  const revokedWire = encodeNonRevocationWire({
    v: 2,
    tagSalt: '5',
    presentationTag: '77',
    entries: [{ credDefId: CRED_DEF_ID, referents: ['adult', 'name'], revoked: true }],
  })

  function options(withReferent: boolean, value: string | undefined, name?: string): VerifyProofOptions {
    return {
      proofRequest: request(withReferent, name),
      proof: {
        requested_proof: {
          revealed_attrs: { name: { sub_proof_index: 0, raw: 'Alice', encoded: '1139481716457488690172217916278103335' } },
          self_attested_attrs: value === undefined ? {} : { kanon_nonrev: value },
          unrevealed_attrs: {},
          predicates: { adult: { sub_proof_index: 0 } },
        },
        proof: {},
        identifiers: [{ schema_id: SCHEMA_ID, cred_def_id: CRED_DEF_ID }],
      },
      schemas: {},
      credentialDefinitions: { [CRED_DEF_ID]: {} },
      revocationRegistries: {},
    } as unknown as VerifyProofOptions
  }

  function chain(result: string, headLagSeconds = 0): Partial<KanonV2Client> {
    return {
      getCredDefAuthorization: vi.fn().mockResolvedValue(ok),
      getRevocationOf: vi.fn().mockResolvedValue(revocable),
      getCredDefAttrNames: vi.fn().mockResolvedValue(attrNames),
      getLatestBlock: vi.fn(async () => freshHead(headLagSeconds)),
      verifyNonRevocation: vi.fn().mockResolvedValue(result),
      verifyNonRevocationAt: vi.fn().mockResolvedValue(result),
    } as unknown as Partial<KanonV2Client>
  }

  it('checks the SNARK with a digest it computes itself, at the head block, for the request nonce', async () => {
    const client = chain('OK')
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name'])))).toBe(true)

    const poseidon = await loadKanonPoseidon()
    const s = revealStatement(attributeSlots(attrNames), [{ name: 'name', encoded: '1139481716457488690172217916278103335' }], [
      { name: 'age', p_type: '>=', p_value: 18 },
    ])
    expect(client.verifyNonRevocation).toHaveBeenCalledWith(
      CRED_DEF_ID,
      { proof: proofWords, root: 9n, nonce: BigInt(nonce), revealDigest: poseidon.revealDigest(s.maskNum, s.masked, s.triples), presentationTag: 77n, tagSalt: 5n },
      expect.objectContaining({ number: 42, endpoint: 0 })
    )
  })

  it.each([
    ['the request has no kanon_nonrev referent', false, wire(['adult', 'name']), 'OK', 'kanon_rev_missing'],
    ['the presentation has no kanon_nonrev value', true, undefined, 'OK', 'kanon_rev_missing'],
    ['the value is not a KNR-2 wire', true, 'pending', 'OK', 'kanon_rev_missing'],
    ['no entry matches the sub-proof referents', true, wire(['name']), 'OK', 'kanon_rev_missing'],
    ['the root is no longer accepted', true, wire(['adult', 'name']), 'ROOT_NOT_ACCEPTED', 'kanon_rev_stale'],
    ['the proof is invalid', true, wire(['adult', 'name']), 'PROOF_INVALID', 'kanon_rev_invalid'],
  ])('rejects when %s', async (_name, withReferent, value, result, reason) => {
    const client = chain(result)
    const { agentContext, service, logger } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(withReferent, value))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining(`VER-002 failed: ${reason}::${CRED_DEF_ID}`))
  })

  const DATED = 'kanon_nonrev_at:1700000000'

  it('checks a dated request at the date in the saved request, never as a check for now', async () => {
    const client = chain('OK')
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name']), DATED))).toBe(true)
    expect(client.verifyNonRevocationAt).toHaveBeenCalledWith(CRED_DEF_ID, 1_700_000_000n, expect.objectContaining({ root: 9n }), expect.objectContaining({ number: 42 }))
    expect(client.verifyNonRevocation).not.toHaveBeenCalled()
  })

  it.each([
    ['the proof is not for that date', DATED, wire(['adult', 'name']), 'kanon_rev_invalid'],
    ['a dated request is answered with a revoked entry', DATED, revokedWire, 'kanon_rev_missing'],
    ['our own request is malformed', 'kanon_nonrev_at:0', wire(['adult', 'name']), 'kanon_rev_request'],
  ])('rejects when %s', async (_name, name, value, reason) => {
    const client = chain('PROOF_INVALID')
    const { agentContext, service, logger } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, value, name))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining(`VER-002 failed: ${reason}::${CRED_DEF_ID}`))
    expect(client.verifyNonRevocation).not.toHaveBeenCalled()
  })

  it.each(['reject', 'warn'] as const)('a credential shared as revoked never passes, authorizationCheck %s', async (authorizationCheck) => {
    const client = chain('OK')
    const { agentContext, service, logger } = fakeContext(client, { authorizationCheck })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, revokedWire))).toBe(false)
    expect(logger.warn).toHaveBeenCalledTimes(1)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(new RegExp(`VER-002 failed: kanon_revoked::${CRED_DEF_ID}: [^;]*$`)))
    expect(client.verifyNonRevocation).not.toHaveBeenCalled()

    vi.spyOn(service, 'client').mockRejectedValue(new KanonV2Error('rpcUnavailable', 'down'))
    expect(await verifier.verifyProof(agentContext, options(true, revokedWire))).toBe(false)
  })

  it.each(['reject', 'warn'] as const)('kanon_revoked from the sdk fails on its own, authorizationCheck %s', async (authorizationCheck) => {
    const { agentContext, service, logger } = fakeContext(chain('OK'), { authorizationCheck })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    const shared = options(true, undefined)
    let reads = 0
    const readOnce = { get kanon_nonrev(): string { return reads++ === 0 ? revokedWire : '' } }
    shared.proof.requested_proof.self_attested_attrs = readOnce
    expect(await verifier.verifyProof(agentContext, shared)).toBe(false)
    expect(reads).toBeGreaterThan(1)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining(`VER-002 failed: kanon_revoked::${CRED_DEF_ID}`))
  })

  it('a dated request with no did:kanon credential in the answer fails, one for now passes without a chain read', async () => {
    const client = chain('OK')
    const { agentContext, service, logger } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    const answered = (name: string): VerifyProofOptions => ({ ...proofOptions([INDY_CRED_DEF]), proofRequest: request(true, name) })
    expect(await verifier.verifyProof(agentContext, answered(DATED))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('VER-002 failed: kanon_rev_missing::-'))
    vi.mocked(service.client).mockClear()
    expect(await verifier.verifyProof(agentContext, answered('kanon_nonrev'))).toBe(true)
    expect(service.client).not.toHaveBeenCalled()
  })

  it('rejects an rpc head more than 30 s old in VER-001, before any authorization or revocation read', async () => {
    const client = chain('OK', 31)
    const { agentContext, service, logger } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name'])))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/VER-001 failed: rpc head 42 is 3\d s old, limit 30 s/))
    expect(client.getCredDefAuthorization).not.toHaveBeenCalled()
    expect(client.verifyNonRevocation).not.toHaveBeenCalled()
  })

  it('runs every VER-001 and VER-002 read at the one head VER-001 read (F5)', async () => {
    const client = chain('OK')
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name'])))).toBe(true)
    expect(client.getLatestBlock).toHaveBeenCalledTimes(1)
    const head = await (client.getLatestBlock as ReturnType<typeof vi.fn>).mock.results[0].value
    expect(client.getCredDefAuthorization).toHaveBeenCalledWith(CRED_DEF_ID, head)
    expect(client.getRevocationOf).toHaveBeenCalledWith(CRED_DEF_ID, head)
    expect(client.getCredDefAttrNames).toHaveBeenCalledWith(CRED_DEF_ID, head)
    expect((client.verifyNonRevocation as ReturnType<typeof vi.fn>).mock.calls[0][2]).toBe(head)
  })

  function holderAhead(authAtNewer: unknown): Partial<KanonV2Client> {
    const head = freshHead()
    const newer = { ...head, number: head.number + 1 }
    return {
      ...chain('OK'),
      getLatestBlock: vi.fn().mockResolvedValueOnce(head).mockResolvedValue(newer),
      getCredDefAuthorization: vi.fn(async (_id: string, at: { number: number }) => (at.number === newer.number ? authAtNewer : ok)),
      verifyNonRevocation: vi.fn(async (_id: string, _proof: unknown, at: { number: number }) => (at.number === newer.number ? 'OK' : 'ROOT_NOT_ACCEPTED')),
    } as unknown as Partial<KanonV2Client>
  }

  it('accepts a holder one block ahead once VER-001 and VER-002 both pass at the newer head', async () => {
    const client = holderAhead(ok)
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name'])))).toBe(true)
    expect(client.getCredDefAuthorization).toHaveBeenLastCalledWith(CRED_DEF_ID, expect.objectContaining({ number: 43 }))
  })

  it('rejects a holder one block ahead when the issuer is revoked at the newer head', async () => {
    const client = holderAhead({ ...ok, authorized: false, issuerOrg: 'REVOKED' })
    const { agentContext, service, logger } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name'])))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(new RegExp(`VER-002 failed: ver001::${CRED_DEF_ID}: VER-001 failed at block 43: .*issuerOrg REVOKED`)))
  })

  it('pins the W3C revocation refusal to the VER-001 head', async () => {
    const client = chain('OK')
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    const w3c = { credentialDefinitions: { [CRED_DEF_ID]: {} } } as unknown as VerifyW3cPresentationOptions
    expect(await verifier.verifyW3cPresentation(agentContext, w3c)).toBe(false)
    const head = await (client.getLatestBlock as ReturnType<typeof vi.fn>).mock.results[0].value
    expect(client.getRevocationOf).toHaveBeenCalledWith(CRED_DEF_ID, head)
  })

  it('runs only after VER-001 passed', async () => {
    const client = { ...chain('OK'), getCredDefAuthorization: vi.fn().mockResolvedValue({ ...ok, authorized: false }) }
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name'])))).toBe(false)
    expect(client.getRevocationOf).not.toHaveBeenCalled()
  })

  it('uses the VER-001 warn mode, with no switch of its own', async () => {
    const { agentContext, service, logger } = fakeContext(chain('ROOT_NOT_ACCEPTED'), { authorizationCheck: 'warn' })
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(true, wire(['adult', 'name'])))).toBe(true)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/VER-002 failed: kanon_rev_stale.*accepted because authorizationCheck is 'warn'/))
  })

  it('skips cred defs without a revRegId', async () => {
    const client = { ...chain('OK'), getRevocationOf: vi.fn().mockResolvedValue(notRevocable) }
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    expect(await verifier.verifyProof(agentContext, options(false, undefined))).toBe(true)
    expect(client.verifyNonRevocation).not.toHaveBeenCalled()
  })

  it('refuses a W3C presentation of a revocable cred def', async () => {
    const { agentContext, service, logger } = fakeContext(chain('OK'))
    const verifier = new KanonWrappedAnonCredsVerifierService(inner(true), service)
    const w3c = { credentialDefinitions: { [CRED_DEF_ID]: {} } } as unknown as VerifyW3cPresentationOptions
    expect(await verifier.verifyW3cPresentation(agentContext, w3c)).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('VER-002 failed: kanon_rev_missing'))
  })
})

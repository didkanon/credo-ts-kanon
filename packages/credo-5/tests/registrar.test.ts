import { DID_STATUS_BY_GOVERNANCE, KanonV2Error, ed25519PublicKeyMultibase } from '@veridid/kanon-sdk/v2'
import { DidDocument, DidRepository, JsonTransformer } from '@credo-ts/core'

import { KanonDidRegistrar } from '../src/dids'

import { DID, asTenant, fakeContext } from './helpers'

const OTHER_VDR_DID = 'did:kanon:otherv:org:16fd2706-8baf-433b-82eb-8c7fada847da'

describe('KanonDidRegistrar', () => {
  const registrar = new KanonDidRegistrar()

  it('refuses deactivate without a transaction, DID status is governance only (D1)', async () => {
    const { agentContext, service } = fakeContext({})
    const writer = vi.spyOn(service, 'writer')
    const r = await new KanonDidRegistrar().deactivate(agentContext, { did: DID })
    expect(r.didState).toEqual({ state: 'failed', reason: DID_STATUS_BY_GOVERNANCE })
    expect(r.didState.state === 'failed' && r.didState.reason).toMatch(/^not supported, DID status is changed by VDR governance/)
    expect(writer).not.toHaveBeenCalled()
    expect(service.client).not.toHaveBeenCalled()
  })

  it('rejects a v1 DID', async () => {
    const result = await registrar.create(fakeContext({}).agentContext, { method: 'kanon', did: `did:kanon:org:0x${'1'.repeat(64)}` })
    expect(result.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^invalidDid: /) })
  })

  it('only creates DIDs in the configured VDR', async () => {
    const result = await registrar.create(fakeContext({}).agentContext, { method: 'kanon', did: OTHER_VDR_DID })
    expect(result.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^wrongVdr: .*configured VDR wyedu/) })
  })

  it.each(['did-communication', 'IndyAgent'])('rejects a %s service, which needs recipientKeys', async (type) => {
    const { agentContext, service } = fakeContext({})
    const writer = vi.spyOn(service, 'writer')
    const result = await registrar.create(agentContext, {
      method: 'kanon',
      options: { services: [{ id: 'didcomm', type, serviceEndpoint: 'https://a.example' }] },
    })
    expect(result.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^unsupportedService: /) })
    expect(writer).not.toHaveBeenCalled()
  })

  it('fails without a signer', async () => {
    const getSignerOrgUuid = vi.fn().mockRejectedValue(new KanonV2Error('noSigner', 'connected without a signer'))
    const result = await registrar.create(fakeContext({ getSignerOrgUuid }).agentContext, { method: 'kanon' })
    expect(result.didState).toMatchObject({ state: 'failed', reason: 'noSigner: connected without a signer' })
  })


  describe('update (D1 key rotation)', () => {
    const OLD_KEY = new Uint8Array(32).fill(1)
    const NEW_KEY = new Uint8Array(32).fill(7)

    function doc(key: Uint8Array): Record<string, unknown> {
      return {
        '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/ed25519-2020/v1'],
        id: DID,
        controller: DID,
        verificationMethod: [{ id: `${DID}#key-1`, type: 'Ed25519VerificationKey2020', controller: DID, publicKeyMultibase: ed25519PublicKeyMultibase(key) }],
        authentication: [`${DID}#key-1`],
        assertionMethod: [`${DID}#key-1`],
        service: [{ id: `${DID}#didcomm`, type: 'DIDCommMessaging', serviceEndpoint: 'https://agent.example/didcomm' }],
      }
    }

    function credoDoc(key: Uint8Array): DidDocument {
      return JsonTransformer.fromJSON(doc(key), DidDocument)
    }

    it('refuses a didDocument for another DID', async () => {
      const updateDid = vi.fn()
      const { ctx } = updateContext(updateDid)
      const other = credoDoc(OLD_KEY)
      other.id = 'did:kanon:wyedu:org:16fd2706-8baf-433b-82eb-8c7fada847da'
      const result = await registrar.update(ctx.agentContext, { did: DID, didDocument: other })
      expect(result.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^invalidDid: /) })
      expect(updateDid).not.toHaveBeenCalled()
    })

    function updateContext(updateDid: ReturnType<typeof vi.fn>): { ctx: ReturnType<typeof fakeContext>; repo: { findCreatedDid: ReturnType<typeof vi.fn>; update: ReturnType<typeof vi.fn>; save: ReturnType<typeof vi.fn> } } {
      let current = doc(OLD_KEY)
      const resolveDid = vi.fn().mockImplementation(async () => ({ didDocument: current }))
      const wrapped = vi.fn().mockImplementation(async (...args: unknown[]) => {
        const out = await updateDid(...args)
        current = doc(NEW_KEY)
        return out
      })
      const ctx = fakeContext({ resolveDid, updateDid: wrapped })
    ;(ctx.agentContext as unknown as { wallet: unknown }).wallet = { createKey: vi.fn().mockResolvedValue({ publicKey: NEW_KEY }) }
      const repo = { findCreatedDid: vi.fn().mockResolvedValue({ did: DID }), update: vi.fn(), save: vi.fn() }
      ctx.registered.set(DidRepository, repo)
      return { ctx, repo }
    }

    it.each(['PENDING', 'APPROVED'])('rotates the key of a %s DID, takes the services from didDocument and updates the DidRecord', async () => {
      const updateDid = vi.fn().mockResolvedValue({ did: DID, txHash: '0xabc' })
      const { ctx, repo } = updateContext(updateDid)
      const result = await registrar.update(ctx.agentContext, { did: DID, didDocument: credoDoc(OLD_KEY) })
      expect(result.didState).toMatchObject({ state: 'finished', did: DID })
      expect(result.didRegistrationMetadata).toEqual({ txHash: '0xabc' })
      expect(updateDid).toHaveBeenCalledWith('3f2504e0-4f89-41d3-9a0c-0305e82c3301', {
        keys: [{ fragment: 'key-1', type: 'Ed25519VerificationKey2020', publicKey: NEW_KEY }],
        relationships: { authentication: ['key-1'], assertionMethod: ['key-1'] },
        services: [{ fragment: 'didcomm', type: 'DIDCommMessaging', serviceEndpoint: 'https://agent.example/didcomm' }],
      })
      expect(repo.update).toHaveBeenCalledTimes(1)
      const saved = repo.update.mock.calls[0][1] as { didDocument: { verificationMethod: { publicKeyMultibase: string }[] } }
      expect(saved.didDocument.verificationMethod[0].publicKeyMultibase).toBe(ed25519PublicKeyMultibase(NEW_KEY))
    })

    it('reports the contract refusal for a SUSPENDED DID and keeps the DidRecord', async () => {
      const updateDid = vi.fn().mockRejectedValue(new KanonV2Error('didNotActive', 'DidNotActive(0x3f25)'))
      const { ctx, repo } = updateContext(updateDid)
      const result = await registrar.update(ctx.agentContext, { did: DID, didDocument: credoDoc(OLD_KEY) })
      expect(result.didState).toMatchObject({ state: 'failed', reason: 'didNotActive: DidNotActive(0x3f25)' })
      expect(repo.update).not.toHaveBeenCalled()
    })

    it.each([[['did:web:a.example']], [[]]])('refuses alsoKnownAs %j before any key or transaction', async (alsoKnownAs) => {
      const updateDid = vi.fn()
      const { ctx, repo } = updateContext(updateDid)
      const didDocument = credoDoc(OLD_KEY)
      didDocument.alsoKnownAs = alsoKnownAs
      const result = await registrar.update(ctx.agentContext, { did: DID, didDocument })
      expect(result.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^unsupportedAlsoKnownAs: /) })
      expect(updateDid).not.toHaveBeenCalled()
      expect((ctx.agentContext as unknown as { wallet: { createKey: ReturnType<typeof vi.fn> } }).wallet.createKey).not.toHaveBeenCalled()
      expect(repo.update).not.toHaveBeenCalled()
    })

    it('only updates DIDs in the configured VDR', async () => {
      const updateDid = vi.fn()
      const { ctx } = updateContext(updateDid)
      const result = await registrar.update(ctx.agentContext, { did: 'did:kanon:otherv:org:16fd2706-8baf-433b-82eb-8c7fada847da', didDocument: credoDoc(OLD_KEY) })
      expect(result.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^wrongVdr: /) })
      expect(updateDid).not.toHaveBeenCalled()
    })

    it('refuses a key rotation from a tenant context before any key or transaction', async () => {
      const updateDid = vi.fn()
      const { ctx, repo } = updateContext(updateDid)
      const result = await registrar.update(asTenant(ctx.agentContext), { did: DID, didDocument: credoDoc(OLD_KEY) })
      expect(result.didState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^notRootContext: /) })
      expect(updateDid).not.toHaveBeenCalled()
      expect(repo.update).not.toHaveBeenCalled()
      expect(repo.save).not.toHaveBeenCalled()
    })

    it('saves a new DidRecord when the root agent has none, so an admin can recover the DID onto a new agent', async () => {
      const updateDid = vi.fn().mockResolvedValue({ did: DID, txHash: '0xabc' })
      const { ctx, repo } = updateContext(updateDid)
      repo.findCreatedDid.mockImplementation(async () => null)
      const result = await registrar.update(ctx.agentContext, { did: DID, didDocument: credoDoc(OLD_KEY) })
      expect(result.didState).toMatchObject({ state: 'finished', did: DID })
      expect(repo.update).not.toHaveBeenCalled()
      expect(repo.save).toHaveBeenCalledTimes(1)
      expect((repo.save.mock.calls[0][1] as { did: string }).did).toBe(DID)
    })
  })

  describe('create from the root context only', () => {
    const KEY = new Uint8Array(32).fill(3)
    const ORG_UUID = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'

    function createContext(): { ctx: ReturnType<typeof fakeContext>; registerDid: ReturnType<typeof vi.fn>; save: ReturnType<typeof vi.fn> } {
      const registerDid = vi.fn().mockResolvedValue({ did: DID, status: 'PENDING', txHash: '0xdef' })
      const resolveDid = vi.fn().mockResolvedValue({
        didDocument: {
          '@context': ['https://www.w3.org/ns/did/v1'],
          id: DID,
          verificationMethod: [{ id: `${DID}#key-1`, type: 'Ed25519VerificationKey2020', controller: DID, publicKeyMultibase: ed25519PublicKeyMultibase(KEY) }],
          authentication: [`${DID}#key-1`],
          assertionMethod: [`${DID}#key-1`],
        },
      })
      const ctx = fakeContext({ registerDid, resolveDid, getSignerOrgUuid: vi.fn().mockResolvedValue(ORG_UUID) })
      ;(ctx.agentContext as unknown as { wallet: unknown }).wallet = { createKey: vi.fn().mockResolvedValue({ publicKey: KEY }) }
      const save = vi.fn()
      ctx.registered.set(DidRepository, { save })
      return { ctx, registerDid, save }
    }

    it('creates and saves the DID from the root context', async () => {
      const { ctx, registerDid, save } = createContext()
      // Credo 0.5 contexts have no isRootAgentContext, so the guard must key on contextCorrelationId alone.
      expect('isRootAgentContext' in ctx.agentContext).toBe(false)
      const result = await registrar.create(ctx.agentContext, { method: 'kanon' })
      expect(result.didState).toMatchObject({ state: 'finished', did: DID })
      expect(registerDid.mock.calls[0][0]).toBe(ORG_UUID)
      expect(save).toHaveBeenCalledTimes(1)
    })

    it('refuses a tenant context before any key or transaction', async () => {
      const { ctx, registerDid, save } = createContext()
      const writer = vi.spyOn(ctx.service, 'writer')
      const result = await registrar.create(asTenant(ctx.agentContext), { method: 'kanon' })
      expect(result).toEqual({
        didDocumentMetadata: {},
        didRegistrationMetadata: {},
        didState: { state: 'failed', reason: expect.stringMatching(/^notRootContext: /) },
      })
      expect(writer).not.toHaveBeenCalled()
      expect(registerDid).not.toHaveBeenCalled()
      expect(save).not.toHaveBeenCalled()
    })
  })
})

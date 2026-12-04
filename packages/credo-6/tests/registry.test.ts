import type { AnonCredsCredentialDefinition, AnonCredsRevocationRegistryDefinition } from '@credo-ts/anoncreds'

import { KanonV2Error } from '@ajna-inc/kanon-sdk/v2'

import { KANON_REVOCATION_NOT_SUPPORTED, KanonAnonCredsRegistry } from '../src/anoncreds'

import { CRED_DEF_ID, DID, asTenant, fakeContext, REV_REG_ID, SCHEMA_ID, VDR } from './helpers'

const schema = { issuerId: DID, name: 'Diploma', version: '1.0', attrNames: ['name', 'degree'] }
const credDefValue = { primary: { n: '1', s: '2', r: { name: '3' }, rctxt: '4', z: '5' } }
const credDef = { issuerId: DID, schemaId: SCHEMA_ID, type: 'CL', tag: 'default', value: credDefValue } as unknown as AnonCredsCredentialDefinition
const revRegDef: AnonCredsRevocationRegistryDefinition = {
  issuerId: DID,
  revocDefType: 'CL_ACCUM',
  credDefId: CRED_DEF_ID,
  tag: '0',
  value: { publicKeys: { accumKey: { z: '1 0' } }, maxCredNum: 10, tailsLocation: 'https://tails.example/h', tailsHash: 'h' },
}
const authorization = {
  credDef: 'APPROVED',
  issuerOrg: 'APPROVED',
  schema: 'APPROVED',
  grant: 'APPROVED',
  did: 'APPROVED',
  schemaOwnerOrg: 'APPROVED',
  schemaKind: 'ORG_OWNED',
  authorized: true,
}

describe('KanonAnonCredsRegistry', () => {
  const registry = new KanonAnonCredsRegistry()

  it('claims did:kanon ids only and never caches', () => {
    expect(registry.methodName).toBe('kanon')
    expect(registry.supportedIdentifier.test(SCHEMA_ID)).toBe(true)
    expect(registry.supportedIdentifier.test('did:indy:sovrin:abc')).toBe(false)
    expect(registry.allowsCaching).toBe(false)
    expect(registry.allowsLocalRecord).toBe(false)
  })

  describe('schemas', () => {
    it('resolves with the kanon metadata', async () => {
      const metadata = { kanon: { vdr: VDR, vdrActive: true, kind: 'ORG_OWNED', status: 'APPROVED', ownerOrgStatus: 'APPROVED' } }
      const getSchema = vi.fn().mockResolvedValue({ schemaId: SCHEMA_ID, schema, schemaMetadata: metadata })
      const { agentContext } = fakeContext({ getSchema })
      expect(await registry.getSchema(agentContext, SCHEMA_ID)).toEqual({
        schemaId: SCHEMA_ID,
        schema,
        schemaMetadata: metadata,
        resolutionMetadata: {},
      })
    })

    it.each([
      [{ error: 'invalid', message: 'x' }, 'invalid'],
      [{ error: 'invalidDid', message: 'x' }, 'invalid'],
      [{ error: 'notFound', message: 'SchemaNotFound' }, 'notFound'],
      [{ error: 'internalError', message: 'x' }, 'internalError'],
    ])('maps read error %o', async (readError, expected) => {
      const { agentContext } = fakeContext({ getSchema: vi.fn().mockResolvedValue(readError) })
      const r = await registry.getSchema(agentContext, SCHEMA_ID)
      expect(r.schema).toBeUndefined()
      expect(r.resolutionMetadata.error).toBe(expected)
    })

    it('maps an rpc failure to internalError', async () => {
      const { agentContext } = fakeContext({ getSchema: vi.fn().mockRejectedValue(new Error('socket hang up')) })
      expect((await registry.getSchema(agentContext, SCHEMA_ID)).resolutionMetadata.error).toBe('internalError')
    })

    it('registers an org-owned schema', async () => {
      const registerOrgSchema = vi.fn().mockResolvedValue({ schemaId: SCHEMA_ID, txHash: '0xabc' })
      const { agentContext } = fakeContext({ registerOrgSchema })
      const r = await registry.registerSchema(agentContext, { schema, options: {} })
      expect(registerOrgSchema).toHaveBeenCalledWith(schema)
      expect(r.schemaState).toEqual({ state: 'finished', schema, schemaId: SCHEMA_ID })
      expect(r.registrationMetadata).toEqual({ txHash: '0xabc' })
    })

    it('fails clearly for a governed schema', async () => {
      const registerOrgSchema = vi.fn().mockRejectedValue(new KanonV2Error('governedSchema', 'governed schemas are registered by a VDR governance proposal'))
      const { agentContext } = fakeContext({ registerOrgSchema })
      const r = await registry.registerSchema(agentContext, { schema, options: {} })
      expect(r.schemaState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^governedSchema: governed schemas/) })
    })

    it('fails in read-only mode', async () => {
      const registerOrgSchema = vi.fn()
      const { agentContext } = fakeContext({ registerOrgSchema }, { privateKey: undefined })
      const r = await registry.registerSchema(agentContext, { schema, options: {} })
      expect(r.schemaState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^noSigner/) })
      expect(registerOrgSchema).not.toHaveBeenCalled()
    })

    it('refuses a tenant context', async () => {
      const registerOrgSchema = vi.fn()
      const { agentContext } = fakeContext({ registerOrgSchema })
      const r = await registry.registerSchema(asTenant(agentContext), { schema, options: {} })
      expect(r).toEqual({
        schemaState: { state: 'failed', schema, reason: expect.stringMatching(/^notRootContext: /) },
        registrationMetadata: {},
        schemaMetadata: {},
      })
      expect(registerOrgSchema).not.toHaveBeenCalled()
    })
  })

  describe('credential definitions', () => {
    it('resolves with the authorization metadata', async () => {
      const revocation = { revRegId: REV_REG_ID, type: 'KANON_NONREV_V2', registry: '0x0000000000000000000000000000000000000001', circuit: 1, depth: 24, graceSeconds: 60 }
      const metadata = { kanon: { vdr: VDR, vdrActive: true, authorization, revocation } }
      const { agentContext } = fakeContext({
        getCredentialDefinition: vi.fn().mockResolvedValue({
          credentialDefinitionId: CRED_DEF_ID,
          credentialDefinition: credDef,
          credentialDefinitionMetadata: metadata,
        }),
      })
      const r = await registry.getCredentialDefinition(agentContext, CRED_DEF_ID)
      expect(r.credentialDefinition).toEqual(credDef)
      expect(r.credentialDefinitionMetadata).toEqual(metadata)
      expect(r.resolutionMetadata).toEqual({})
    })

    it('registers a non-revocable cred def by default', async () => {
      const registerCredentialDefinition = vi.fn().mockResolvedValue({ credentialDefinitionId: CRED_DEF_ID, txHash: '0x1' })
      const { agentContext } = fakeContext({ registerCredentialDefinition })
      const r = await registry.registerCredentialDefinition(agentContext, { credentialDefinition: credDef, options: {} })
      expect(registerCredentialDefinition).toHaveBeenCalledWith({
        issuerId: DID,
        schemaId: SCHEMA_ID,
        tag: 'default',
        type: 'CL',
        value: credDefValue,
        revocable: false,
      })
      expect(r.credentialDefinitionState).toEqual({ state: 'finished', credentialDefinition: credDef, credentialDefinitionId: CRED_DEF_ID })
      expect(r.registrationMetadata).toEqual({ txHash: '0x1' })
    })

    it('asks for a KNR-2 registry with kanonRevocable and returns its id', async () => {
      const registerCredentialDefinition = vi
        .fn()
        .mockResolvedValue({ credentialDefinitionId: CRED_DEF_ID, revocationRegistryDefinitionId: REV_REG_ID, txHash: '0x1' })
      const { agentContext } = fakeContext({ registerCredentialDefinition })
      const r = await registry.registerCredentialDefinition(agentContext, { credentialDefinition: credDef, options: { kanonRevocable: true } })
      expect(registerCredentialDefinition.mock.calls[0][0].revocable).toBe(true)
      expect(r.registrationMetadata).toEqual({ txHash: '0x1', revocationRegistryDefinitionId: REV_REG_ID })
    })

    it('passes the sdk refusal of a CL_ACCUM value through', async () => {
      const registerCredentialDefinition = vi
        .fn()
        .mockRejectedValue(new KanonV2Error('revocationKeyNotAllowed', 'the cred def value has a revocation key, use revocable (kanon_revocable)'))
      const { agentContext } = fakeContext({ registerCredentialDefinition })
      const withRevocation = { ...credDef, value: { ...credDefValue, revocation: { g: '1 2' } } } as unknown as AnonCredsCredentialDefinition
      const r = await registry.registerCredentialDefinition(agentContext, { credentialDefinition: withRevocation, options: { supportRevocation: true } })
      expect(r.credentialDefinitionState).toMatchObject({ state: 'failed', reason: expect.stringMatching(/^revocationKeyNotAllowed: .*kanon_revocable/) })
    })

    it('surfaces the contract error code', async () => {
      const { agentContext } = fakeContext({
        registerCredentialDefinition: vi.fn().mockRejectedValue(new KanonV2Error('grantNotApproved', 'GrantNotApproved(...)')),
      })
      const r = await registry.registerCredentialDefinition(agentContext, { credentialDefinition: credDef, options: {} })
      expect(r.credentialDefinitionState).toMatchObject({ state: 'failed', reason: 'grantNotApproved: GrantNotApproved(...)' })
    })

    it('refuses a tenant context', async () => {
      const registerCredentialDefinition = vi.fn()
      const { agentContext } = fakeContext({ registerCredentialDefinition })
      const r = await registry.registerCredentialDefinition(asTenant(agentContext), { credentialDefinition: credDef, options: {} })
      expect(r).toEqual({
        credentialDefinitionState: { state: 'failed', credentialDefinition: credDef, reason: expect.stringMatching(/^notRootContext: /) },
        registrationMetadata: {},
        credentialDefinitionMetadata: {},
      })
      expect(registerCredentialDefinition).not.toHaveBeenCalled()
    })
  })

  describe('CL_ACCUM revocation objects', () => {
    it('never reads the chain and says did:kanon uses KANON_NONREV_V2', async () => {
      const { agentContext, service } = fakeContext({})
      expect(KANON_REVOCATION_NOT_SUPPORTED).toBe('not supported, did:kanon uses KANON_NONREV_V2')

      const def = await registry.getRevocationRegistryDefinition(agentContext, REV_REG_ID)
      expect(def).toEqual({
        revocationRegistryDefinitionId: REV_REG_ID,
        revocationRegistryDefinitionMetadata: {},
        resolutionMetadata: { error: 'notSupported', message: KANON_REVOCATION_NOT_SUPPORTED },
      })
      const list = await registry.getRevocationStatusList(agentContext, REV_REG_ID, 1)
      expect(list.revocationStatusList).toBeUndefined()
      expect(list.resolutionMetadata).toEqual({ error: 'notSupported', message: KANON_REVOCATION_NOT_SUPPORTED })

      const registeredDef = await registry.registerRevocationRegistryDefinition(agentContext, { revocationRegistryDefinition: revRegDef, options: {} })
      expect(registeredDef.revocationRegistryDefinitionState).toEqual({
        state: 'failed',
        revocationRegistryDefinition: revRegDef,
        reason: KANON_REVOCATION_NOT_SUPPORTED,
      })
      const statusList = { issuerId: DID, revRegDefId: REV_REG_ID, revocationList: [0], currentAccumulator: '21 ACC' }
      const registeredList = await registry.registerRevocationStatusList(agentContext, { revocationStatusList: statusList, options: {} })
      expect(registeredList.revocationStatusListState).toEqual({ state: 'failed', revocationStatusList: statusList, reason: KANON_REVOCATION_NOT_SUPPORTED })
      expect(service.client).not.toHaveBeenCalled()
    })
  })
})

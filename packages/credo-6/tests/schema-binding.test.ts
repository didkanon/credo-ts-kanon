import type { AnonCredsVerifierService, VerifyProofOptions, VerifyW3cPresentationOptions } from '@credo-ts/anoncreds'
import type { KanonV2Client } from '@ajna-inc/kanon-sdk/v2'

import { anoncreds } from '@hyperledger/anoncreds-nodejs'
import { Credential, CredentialDefinition, CredentialOffer, CredentialRequest, LinkSecret, Presentation, Schema } from '@hyperledger/anoncreds-shared'

import { KanonWrappedAnonCredsVerifierService } from '../src/anoncreds'

import { fakeContext } from './helpers'

const GOV = 'did:kanon:wyedu:org:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const ROGUE = 'did:kanon:wyedu:org:3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const S1 = `${GOV}/anoncreds/v0/SCHEMA/11111111-1111-4111-8111-111111111111`
const S2 = `${ROGUE}/anoncreds/v0/SCHEMA/22222222-2222-4222-8222-222222222222`
const K = `${ROGUE}/anoncreds/v0/CLAIM_DEF/33333333-3333-4333-8333-333333333333`
const INDY_CRED_DEF = 'did:indy:sovrin:Th7MpTaRZVRYnPiabds81Y/anoncreds/v0/CLAIM_DEF/1/default'
const INDY_SCHEMA = 'did:indy:sovrin:Th7MpTaRZVRYnPiabds81Y/anoncreds/v0/SCHEMA/Diploma/1.0'

const authorized = {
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

function chain(): Partial<KanonV2Client> {
  return {
    getLatestBlock: vi.fn(async () => ({ number: 7, timestamp: Math.floor(Date.now() / 1000), endpoint: 0 })),
    getCredDefAuthorization: vi.fn().mockResolvedValue(authorized),
    getCredDefSchemaId: vi.fn().mockResolvedValue(S2),
    getRevocationOf: vi.fn().mockResolvedValue({ status: 'APPROVED', revRegId: null }),
  } as unknown as Partial<KanonV2Client>
}

// The anoncreds-rs check Credo runs, without the Credo agent around it.
const anoncredsRs: AnonCredsVerifierService = {
  verifyProof: async (_ctx: unknown, o: VerifyProofOptions) =>
    Presentation.fromJson(o.proof as never).verify({
      presentationRequest: o.proofRequest as never,
      schemas: o.schemas as never,
      credentialDefinitions: o.credentialDefinitions as never,
    }),
  verifyW3cPresentation: async () => true,
} as unknown as AnonCredsVerifierService

/** A credential on the org-owned S2, presented for a request that restricts `schema_id` to `restrictTo`. */
function presentation(restrictTo: string, presentedSchemaId: string): VerifyProofOptions {
  expect(anoncreds).toBeDefined()
  const attrs = ['name', 'gpa']
  const s1 = Schema.create({ name: 'state-diploma', version: '1.0', issuerId: GOV, attributeNames: attrs })
  const s2 = Schema.create({ name: 'my-own-schema', version: '1.0', issuerId: ROGUE, attributeNames: attrs })
  const { credentialDefinition, credentialDefinitionPrivate, keyCorrectnessProof } = CredentialDefinition.create({
    schemaId: S2,
    schema: s2,
    issuerId: ROGUE,
    tag: 't',
    signatureType: 'CL',
    supportRevocation: false,
  })
  const offer = CredentialOffer.create({ schemaId: S2, credentialDefinitionId: K, keyCorrectnessProof })
  const linkSecret = LinkSecret.create()
  const { credentialRequest, credentialRequestMetadata } = CredentialRequest.create({
    entropy: 'e',
    credentialDefinition,
    credentialOffer: offer,
    linkSecret,
    linkSecretId: 'default',
  })
  const credential = Credential.create({
    credentialDefinition,
    credentialDefinitionPrivate,
    credentialOffer: offer,
    credentialRequest,
    attributeRawValues: { name: 'Mallory', gpa: '4' },
  }).process({ credentialDefinition, credentialRequestMetadata, linkSecret })
  const request = {
    name: 'p',
    version: '1',
    nonce: anoncreds.generateNonce(),
    requested_attributes: { gpa: { name: 'gpa', restrictions: [{ schema_id: restrictTo }] } },
    requested_predicates: {},
  }
  const proof = Presentation.create({
    presentationRequest: request as never,
    credentials: [{ credential }],
    credentialsProve: [{ entryIndex: 0, referent: 'gpa', isPredicate: false, reveal: true }],
    selfAttest: {},
    linkSecret,
    schemas: { [S2]: s2 },
    credentialDefinitions: { [K]: credentialDefinition },
  }).toJson() as { identifiers: { schema_id: string }[] }
  proof.identifiers[0].schema_id = presentedSchemaId
  const schemas = { [S1]: s1.toJson(), [S2]: s2.toJson() }
  return {
    proofRequest: request,
    proof,
    schemas: { [presentedSchemaId]: schemas[presentedSchemaId as keyof typeof schemas] },
    credentialDefinitions: { [K]: credentialDefinition.toJson() },
    revocationRegistries: {},
  } as unknown as VerifyProofOptions
}

function idsOnly(identifiers: { schema_id: string; cred_def_id: string }[]): VerifyProofOptions {
  return {
    proofRequest: { name: 'p', version: '1', nonce: '1', requested_attributes: {}, requested_predicates: {} },
    proof: { requested_proof: { revealed_attrs: {}, self_attested_attrs: {}, unrevealed_attrs: {}, predicates: {} }, proof: {}, identifiers },
    schemas: {},
    credentialDefinitions: Object.fromEntries(identifiers.map((i) => [i.cred_def_id, {}])),
    revocationRegistries: {},
  } as unknown as VerifyProofOptions
}

const passes = { verifyProof: async () => true, verifyW3cPresentation: async () => true } as unknown as AnonCredsVerifierService

describe('VER-001 rule 4: the presented schema_id must be the cred def schema on chain (F50)', () => {
  it('accepts the honest presentation and checks the schema at the VER-001 head', async () => {
    const client = chain()
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(anoncredsRs, service)
    expect(await verifier.verifyProof(agentContext, presentation(S2, S2))).toBe(true)
    const head = await (client.getLatestBlock as ReturnType<typeof vi.fn>).mock.results[0].value
    expect(client.getCredDefSchemaId).toHaveBeenCalledWith(K, head)
  })

  it('rejects identifiers[0].schema_id rewritten by the holder to a governed schema after Presentation.create', async () => {
    const options = presentation(S1, S1)
    expect(await anoncredsRs.verifyProof({} as never, options)).toBe(true)
    const { agentContext, service, logger } = fakeContext(chain())
    const verifier = new KanonWrappedAnonCredsVerifierService(anoncredsRs, service)
    expect(await verifier.verifyProof(agentContext, options)).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining(`${K}: schema_id "${S1}" is not the cred def's schema ${S2}`))
  })

  it('rejects a did:kanon schema_id paired with a cred def of another method', async () => {
    const { agentContext, service, logger } = fakeContext(chain())
    const verifier = new KanonWrappedAnonCredsVerifierService(passes, service)
    expect(await verifier.verifyProof(agentContext, idsOnly([{ schema_id: S1, cred_def_id: INDY_CRED_DEF }]))).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('a did:kanon schema_id needs a did:kanon cred_def_id'))
  })

  it('rejects a did:kanon cred def presented with a schema_id of another method', async () => {
    const { agentContext, service } = fakeContext(chain())
    const verifier = new KanonWrappedAnonCredsVerifierService(passes, service)
    expect(await verifier.verifyProof(agentContext, idsOnly([{ schema_id: INDY_SCHEMA, cred_def_id: K }]))).toBe(false)
  })

  it('rejects when the schema reference cannot be read', async () => {
    const client = { ...chain(), getCredDefSchemaId: vi.fn().mockRejectedValue(new Error('down')) }
    const { agentContext, service } = fakeContext(client)
    const verifier = new KanonWrappedAnonCredsVerifierService(passes, service)
    expect(await verifier.verifyProof(agentContext, idsOnly([{ schema_id: S2, cred_def_id: K }]))).toBe(false)
  })

  it('rejects a W3C credential whose credentialSchema.schema is not the chain schema', async () => {
    const w3c = (schema: string): VerifyW3cPresentationOptions =>
      ({
        presentation: { verifiableCredential: [{ credentialSchema: { type: 'AnonCredsDefinition', definition: K, schema } }] },
        credentialDefinitions: { [K]: {} },
      }) as unknown as VerifyW3cPresentationOptions
    const { agentContext, service } = fakeContext(chain())
    const verifier = new KanonWrappedAnonCredsVerifierService(passes, service)
    expect(await verifier.verifyW3cPresentation(agentContext, w3c(S2))).toBe(true)
    expect(await verifier.verifyW3cPresentation(agentContext, w3c(S1))).toBe(false)
  })
})

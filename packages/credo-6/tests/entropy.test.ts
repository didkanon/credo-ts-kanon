import { anoncreds } from '@hyperledger/anoncreds-nodejs'

import {
  Credential,
  CredentialDefinition,
  CredentialOffer,
  CredentialRequest,
  LinkSecret,
  Schema,
} from '@hyperledger/anoncreds-shared'

import { commitmentFromEntropy, createHolderCommitment, loadKanonPoseidon } from '@ajna-inc/kanon-sdk/v2'

// REVOCATION.md section 11 step 4 "write first": stock anoncreds-rs must carry a kanon:hc1 entropy through the
// request and still let the issuer sign a credential the holder can process.
describe('anoncreds-rs with a kanon:hc1 entropy', () => {
  it('keeps the entropy in the request and issues a credential from it', async () => {
    expect(anoncreds).toBeDefined()
    const poseidon = await loadKanonPoseidon()
    const issuerId = 'did:kanon:wyedu:org:3f2504e0-4f89-41d3-9a0c-0305e82c3301'
    const schemaId = `${issuerId}/anoncreds/v0/SCHEMA/9b2f6c1e-8d4a-4f0b-a1c2-3d4e5f60718a`
    const credDefId = `${issuerId}/anoncreds/v0/CLAIM_DEF/1c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d`

    const schema = Schema.create({ name: 'diploma', version: '1.0', issuerId, attributeNames: ['name', 'degree'] })
    const { credentialDefinition, credentialDefinitionPrivate, keyCorrectnessProof } = CredentialDefinition.create({
      schemaId,
      schema,
      issuerId,
      tag: 'kanon',
      signatureType: 'CL',
      supportRevocation: false,
    })
    const offer = CredentialOffer.create({ schemaId, credentialDefinitionId: credDefId, keyCorrectnessProof })
    const linkSecret = LinkSecret.create()
    const secret = createHolderCommitment(poseidon, linkSecret)
    expect(secret.entropy).toMatch(/^kanon:hc1:[0-9a-f]{64}$/)

    const { credentialRequest, credentialRequestMetadata } = CredentialRequest.create({
      entropy: secret.entropy,
      credentialDefinition,
      credentialOffer: offer,
      linkSecret,
      linkSecretId: 'default',
    })
    const requestJson = credentialRequest.toJson() as { entropy?: string; prover_did?: string }
    expect(requestJson.entropy).toBe(secret.entropy)
    expect(requestJson.prover_did).toBeUndefined()
    expect(commitmentFromEntropy(requestJson.entropy)).toBe(secret.commitment)

    const roundTripped = CredentialRequest.fromJson(credentialRequest.toJson())
    const credential = Credential.create({
      credentialDefinition,
      credentialDefinitionPrivate,
      credentialOffer: offer,
      credentialRequest: roundTripped,
      attributeRawValues: { name: 'Alice', degree: 'BSc' },
    })
    const processed = credential.process({ credentialDefinition, credentialRequestMetadata, linkSecret })
    const values = (processed.toJson() as { values: Record<string, { raw: string; encoded: string }> }).values
    expect(values.name.raw).toBe('Alice')
    expect(values.degree.encoded).toMatch(/^\d+$/)

    for (const h of [schema, credentialDefinition, credentialDefinitionPrivate, keyCorrectnessProof, offer, credentialRequest, roundTripped, credentialRequestMetadata, credential, processed]) {
      h.handle.clear()
    }
  })
})

import type {
  AnonCredsCredential,
  AnonCredsCredentialInfo,
  AnonCredsHolderService,
  AnonCredsProof,
  AnonCredsProofRequest,
  AnonCredsSelectedCredentials,
  CreateCredentialRequestOptions,
  CreateCredentialRequestReturn,
  CreateLinkSecretOptions,
  CreateLinkSecretReturn,
  CreateProofOptions,
  CreateW3cPresentationOptions,
  GetCredentialOptions,
  GetCredentialsForProofRequestOptions,
  GetCredentialsForProofRequestReturn,
  GetCredentialsOptions,
  LegacyToW3cCredentialOptions,
  StoreCredentialOptions,
  W3cToLegacyCredentialOptions,
} from '@credo-ts/anoncreds'
import type { AgentContext, W3cJsonLdVerifiableCredential, W3cJsonLdVerifiablePresentation } from '@credo-ts/core'
import type { HolderCredentialProofInput, KanonProver } from '@ajna-inc/kanon-sdk/v2'
import type { JsonObject } from '@hyperledger/anoncreds-shared'

import {
  KanonRevocationError,
  NONREV_REFERENT,
  activationStartBlock,
  createHolderCommitment,
  createNonRevocationPresentation,
  credDefFeltOf,
  credentialLeaf,
  isKanonReadError,
  parseObjectId,
  splitLinkSecret,
} from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsLinkSecretRepository, AnonCredsModuleConfig, storeLinkSecret } from '@credo-ts/anoncreds'
import { W3cCredentialRepository } from '@credo-ts/core'
import { CredentialRequest } from '@hyperledger/anoncreds-shared'

import { KanonClientService } from '../../ledger'
import { KanonProverProvider } from '../../revocation/KanonProverProvider'
import { KanonRevocationSyncService } from '../../revocation/KanonRevocationSyncService'
import { NO_REVOCABLE_CREDENTIALS, receivedAsOf } from '../../revocation/proofRequest'
import { kanonPoseidon } from '../../revocation/poseidon'
import {
  KANON_REVOCATION_CREDENTIAL_METADATA_KEY,
  KANON_REVOCATION_RECORD_VERSION,
  deleteRevocationRecord,
  findRevocationRecord,
  saveRevocationRecord,
  updateRevocationRecord,
} from '../../revocation/records'

export const OriginalAnonCredsHolderServiceSymbol = Symbol('OriginalAnonCredsHolderService')

export interface KanonSelectedCredentials extends AnonCredsSelectedCredentials {
  /**
   * Ids of selected credentials the person chose to share although they are revoked now. The verifier is told they are
   * revoked and its check fails. A request about a past date ignores it. Never fill it in without asking.
   */
  shareRevoked?: string[]
}

interface CredentialGroup {
  credentialId: string
  credentialInfo: AnonCredsCredentialInfo
  referents: string[]
  revealed: string[]
  predicates: { name: string; p_type: string; p_value: number }[]
}

function isKanonCredDefId(id: string): boolean {
  const parsed = parseObjectId(id)
  return parsed !== null && parsed.type === 'CLAIM_DEF'
}

function groupByCredential(request: AnonCredsProofRequest, selected: AnonCredsSelectedCredentials): CredentialGroup[] {
  const groups = new Map<string, CredentialGroup>()
  const groupOf = (credentialId: string, credentialInfo: AnonCredsCredentialInfo): CredentialGroup => {
    let g = groups.get(credentialId)
    if (g === undefined) {
      g = { credentialId, credentialInfo, referents: [], revealed: [], predicates: [] }
      groups.set(credentialId, g)
    }
    return g
  }
  for (const [referent, match] of Object.entries(selected.attributes)) {
    const g = groupOf(match.credentialId, match.credentialInfo)
    g.referents.push(referent)
    if (!match.revealed) continue
    const attribute = request.requested_attributes[referent]
    g.revealed.push(...(attribute?.name !== undefined ? [attribute.name] : (attribute?.names ?? [])))
  }
  for (const [referent, match] of Object.entries(selected.predicates)) {
    const g = groupOf(match.credentialId, match.credentialInfo)
    const p = request.requested_predicates[referent]
    if (p === undefined) throw new KanonRevocationError('invalidRequest', `predicate referent ${referent} is not in the proof request`)
    g.referents.push(referent)
    g.predicates.push({ name: p.name, p_type: p.p_type, p_value: p.p_value })
  }
  return [...groups.values()]
}

/**
 * KNR-2 holder (REVOCATION.md section 6). For Kanon revocable cred defs the credential request carries the holder
 * commitment as entropy, stored credentials are linked to their leaf, and proofs carry `kanon_nonrev`. Every other
 * call goes to the wrapped service unchanged.
 */
export class KanonWrappedAnonCredsHolderService implements AnonCredsHolderService {
  public constructor(
    private readonly inner: AnonCredsHolderService,
    private readonly clientService: KanonClientService,
    private readonly sync: KanonRevocationSyncService,
    private readonly provers: KanonProverProvider
  ) {}

  public async createCredentialRequest(
    agentContext: AgentContext,
    options: CreateCredentialRequestOptions
  ): Promise<CreateCredentialRequestReturn> {
    const credDefId = options.credentialOffer.cred_def_id
    if (!isKanonCredDefId(credDefId)) return this.inner.createCredentialRequest(agentContext, options)
    const client = await this.clientService.client()
    const resolved = await client.getCredentialDefinition(credDefId)
    if (isKanonReadError(resolved)) {
      throw new KanonRevocationError(resolved.error, `cannot resolve ${credDefId} to build the credential request: ${resolved.message}`)
    }
    if (resolved.credentialDefinitionMetadata.kanon.revocation === undefined) {
      return this.inner.createCredentialRequest(agentContext, options)
    }
    if (options.useLegacyProverDid === true) throw new KanonRevocationError('invalidRequest', 'did:kanon cred defs never use a legacy prover_did')

    const linkSecret = await this.linkSecretFor(agentContext, options.linkSecretId)
    const secret = createHolderCommitment(await kanonPoseidon(this.clientService.config), linkSecret.value)
    const startBlock = await activationStartBlock(client)

    // Same create call as AnonCredsRsHolderService.createCredentialRequest (@credo-ts/anoncreds 0.6.3), with Kanon entropy.
    let created: ReturnType<typeof CredentialRequest.create> | undefined
    try {
      created = CredentialRequest.create({
        entropy: secret.entropy,
        credentialDefinition: options.credentialDefinition as unknown as JsonObject,
        credentialOffer: options.credentialOffer as unknown as JsonObject,
        linkSecret: linkSecret.value,
        linkSecretId: linkSecret.linkSecretId,
      })
      const out = {
        credentialRequest: created.credentialRequest.toJson() as unknown as CreateCredentialRequestReturn['credentialRequest'],
        credentialRequestMetadata: created.credentialRequestMetadata.toJson() as unknown as CreateCredentialRequestReturn['credentialRequestMetadata'],
      }
      await saveRevocationRecord(agentContext, {
        version: KANON_REVOCATION_RECORD_VERSION,
        credDefId,
        linkSecretId: linkSecret.linkSecretId,
        blind: secret.blind.toString(),
        commitment: secret.commitment.toString(),
        requestNonce: out.credentialRequestMetadata.nonce,
        startBlock,
        issuedStartBlock: startBlock,
        state: 'requested',
      })
      return out
    } finally {
      created?.credentialRequest.handle.clear()
      created?.credentialRequestMetadata.handle.clear()
    }
  }

  public async storeCredential(
    agentContext: AgentContext,
    options: StoreCredentialOptions,
    metadata?: Record<string, unknown>
  ): Promise<string> {
    const credentialId = await this.inner.storeCredential(agentContext, options, metadata)
    const record = await findRevocationRecord(agentContext, { requestNonce: options.credentialRequestMetadata.nonce, state: 'requested' })
    if (record === null) return credentialId

    const c = record.content
    c.credentialId = credentialId
    c.storedAt = Date.now()
    try {
      if (options.credentialDefinitionId !== c.credDefId) {
        throw new KanonRevocationError('credDefMismatch', `credential is for ${options.credentialDefinitionId}, the request was for ${c.credDefId}`)
      }
      const values = (options.credential as Partial<AnonCredsCredential>).values
      if (values === undefined) throw new KanonRevocationError('unsupportedCredential', 'KNR-2 needs the AnonCreds credential with its encoded values')
      c.attrNames = [...options.schema.attrNames]
      c.encodedValues = Object.fromEntries(Object.entries(values).map(([name, v]) => [name, v.encoded]))
      c.leaf = credentialLeaf(await kanonPoseidon(this.clientService.config), {
        credDefId: c.credDefId,
        attrNames: c.attrNames,
        encodedValues: c.encodedValues,
        commitment: BigInt(c.commitment),
      }).toString()
      c.state = 'activating'
    } catch (e) {
      c.state = 'failed'
      c.error = e instanceof Error ? e.message : String(e)
    }
    await updateRevocationRecord(agentContext, record)

    const repository = agentContext.dependencyManager.resolve(W3cCredentialRepository)
    const w3c = await repository.findById(agentContext, credentialId)
    if (w3c !== null) {
      w3c.metadata.set(KANON_REVOCATION_CREDENTIAL_METADATA_KEY, { recordId: record.id, credDefId: c.credDefId })
      await repository.update(agentContext, w3c)
    }
    return credentialId
  }

  public async createProof(agentContext: AgentContext, options: CreateProofOptions): Promise<AnonCredsProof> {
    const { proofRequest } = options
    const { shareRevoked = [], ...selectedCredentials } = options.selectedCredentials as KanonSelectedCredentials
    const asOf = receivedAsOf(proofRequest)
    if (asOf === undefined) return this.inner.createProof(agentContext, options)

    const client = await this.clientService.client()
    const credentials: HolderCredentialProofInput[] = []
    // Each tree keeps the circuit it was created on, so one presentation can need several provers (REVOCATION.md section 2.3).
    const proverByCredDef = new Map<string, KanonProver>()
    for (const g of groupByCredential(proofRequest, selectedCredentials)) {
      const credDefId = g.credentialInfo.credentialDefinitionId
      if (!isKanonCredDefId(credDefId)) continue
      if ((await client.getRevocationOf(credDefId)).revRegId === null) continue

      const { record, synced } = await this.sync.proofMaterial(agentContext, g.credentialId)
      const c = record.content
      const vdr = (parseObjectId(credDefId) as { vdr: string }).vdr
      const prover = await this.provers.proverFor(client, vdr, c.circuit as number)
      const felt = credDefFeltOf(credDefId).toString()
      if ((proverByCredDef.get(felt) ?? prover) !== prover) {
        throw new KanonRevocationError('unsupported', `two selected cred defs share the cred def felt of ${credDefId} but not a circuit`)
      }
      proverByCredDef.set(felt, prover)
      const linkSecret = await this.linkSecretFor(agentContext, c.linkSecretId)
      credentials.push({
        credDefId,
        attrNames: c.attrNames as string[],
        encodedValues: c.encodedValues as Record<string, string>,
        secret: { ...splitLinkSecret(linkSecret.value), blind: BigInt(c.blind) },
        leafIndex: c.leafIndex as number,
        root: synced.root,
        path: synced.path,
        issuedAt: synced.issuedAt,
        revokedAt: synced.revokedAt,
        blockTimestamp: synced.blockTimestamp,
        allowRevoked: shareRevoked.includes(g.credentialId),
        referents: g.referents,
        revealed: g.revealed,
        predicates: g.predicates,
      })
    }

    let value = NO_REVOCABLE_CREDENTIALS
    if (credentials.length > 0) {
      const prover: KanonProver = { prove: (input) => (proverByCredDef.get(input.credDefFelt.toString()) as KanonProver).prove(input) }
      value = (await createNonRevocationPresentation(prover, await kanonPoseidon(this.clientService.config), { nonce: proofRequest.nonce, asOf, credentials })).encoded
    }
    return this.inner.createProof(agentContext, {
      ...options,
      selectedCredentials: {
        ...selectedCredentials,
        selfAttestedAttributes: { ...selectedCredentials.selfAttestedAttributes, [NONREV_REFERENT]: value },
      },
    })
  }

  private async linkSecretFor(agentContext: AgentContext, linkSecretId: string | undefined): Promise<{ linkSecretId: string; value: string }> {
    const repository = agentContext.dependencyManager.resolve(AnonCredsLinkSecretRepository)
    let record = linkSecretId !== undefined ? await repository.getByLinkSecretId(agentContext, linkSecretId) : await repository.findDefault(agentContext)
    if (record === null) {
      if (!agentContext.dependencyManager.resolve(AnonCredsModuleConfig).autoCreateLinkSecret) {
        throw new KanonRevocationError('noLinkSecret', 'no link secret given and no default link secret found')
      }
      const created = await this.inner.createLinkSecret(agentContext, {})
      record = await storeLinkSecret(agentContext, { linkSecretId: created.linkSecretId, linkSecretValue: created.linkSecretValue, setAsDefault: true })
    }
    if (record.value === undefined) throw new KanonRevocationError('noLinkSecret', `link secret ${record.linkSecretId} has no stored value`)
    return { linkSecretId: record.linkSecretId, value: record.value }
  }

  public createLinkSecret(agentContext: AgentContext, options: CreateLinkSecretOptions): Promise<CreateLinkSecretReturn> {
    return this.inner.createLinkSecret(agentContext, options)
  }

  public getCredential(agentContext: AgentContext, options: GetCredentialOptions): Promise<AnonCredsCredentialInfo> {
    return this.inner.getCredential(agentContext, options)
  }

  public getCredentials(agentContext: AgentContext, options: GetCredentialsOptions): Promise<AnonCredsCredentialInfo[]> {
    return this.inner.getCredentials(agentContext, options)
  }

  public async deleteCredential(agentContext: AgentContext, credentialId: string): Promise<void> {
    await this.inner.deleteCredential(agentContext, credentialId)
    const record = await findRevocationRecord(agentContext, { credentialId })
    if (record !== null) await deleteRevocationRecord(agentContext, record)
  }

  public getCredentialsForProofRequest(
    agentContext: AgentContext,
    options: GetCredentialsForProofRequestOptions
  ): Promise<GetCredentialsForProofRequestReturn> {
    return this.inner.getCredentialsForProofRequest(agentContext, options)
  }

  public createW3cPresentation(agentContext: AgentContext, options: CreateW3cPresentationOptions): Promise<W3cJsonLdVerifiablePresentation> {
    return this.inner.createW3cPresentation(agentContext, options)
  }

  public w3cToLegacyCredential(agentContext: AgentContext, options: W3cToLegacyCredentialOptions): Promise<AnonCredsCredential> {
    return this.inner.w3cToLegacyCredential(agentContext, options)
  }

  public legacyToW3cCredential(agentContext: AgentContext, options: LegacyToW3cCredentialOptions): Promise<W3cJsonLdVerifiableCredential> {
    return this.inner.legacyToW3cCredential(agentContext, options)
  }

  public generateNonce(agentContext: AgentContext): string {
    return this.inner.generateNonce(agentContext)
  }
}

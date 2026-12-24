import type {
  AgentContext,
  DidCreateOptions,
  DidCreateResult,
  DidDeactivateOptions,
  DidDeactivateResult,
  DidRegistrar,
  DidUpdateOptions,
  DidUpdateResult,
} from '@credo-ts/core'

import type { DidServiceInput } from '@veridid/kanon-sdk/v2'

import { DID_STATUS_BY_GOVERNANCE, KanonV2Error, isKanonReadError, parseDid } from '@veridid/kanon-sdk/v2'
import { DidDocument, DidDocumentRole, DidRecord, DidRepository, Kms } from '@credo-ts/core'

import { kanonErrorReason, rootWriter } from '../ledger'

import { DIDCOMM_V1_SERVICE_TYPES, toCredoDidDocument } from './KanonDidResolver'

export interface KanonDidServiceOptions {
  /** Fragment only, for example `didcomm`. */
  id: string
  type: string
  serviceEndpoint: string
}

export interface KanonDidCreateOptions extends DidCreateOptions {
  method: 'kanon'
  /** Optional. Must be `did:kanon:<configured vdr>:org:<orgUuid>`. */
  did?: string
  options?: {
    /** Defaults to the configured `orgUuid`, then to the org the key belongs to. */
    orgUuid?: string
    services?: KanonDidServiceOptions[]
  }
}

export interface KanonDidUpdateOptions extends DidUpdateOptions {
  did: string
}

export interface KanonDidDeactivateOptions extends DidDeactivateOptions {
  did: string
}

const KEY_FRAGMENT = 'key-1'

export class KanonDidRegistrar implements DidRegistrar {
  public readonly supportedMethods = ['kanon']

  public async create(agentContext: AgentContext, options: KanonDidCreateOptions): Promise<DidCreateResult> {
    try {
      const v1Service = options.options?.services?.find((s) => DIDCOMM_V1_SERVICE_TYPES.includes(s.type))
      if (v1Service !== undefined) throw unsupportedV1Service(v1Service.type)
      const client = await rootWriter(agentContext)
      const orgUuid = await this.orgUuidFor(options, client.vdr, () => client.getSignerOrgUuid())

      const kms = agentContext.dependencyManager.resolve(Kms.KeyManagementApi)
      const { keyId, publicJwk } = await kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
      const publicKey = Kms.PublicJwk.fromPublicJwk(publicJwk).publicKey.publicKey

      const { did, status, txHash } = await client.registerDid(orgUuid, {
        keys: [{ fragment: KEY_FRAGMENT, type: 'Ed25519VerificationKey2020', publicKey }],
        relationships: { authentication: [KEY_FRAGMENT], assertionMethod: [KEY_FRAGMENT] },
        services: (options.options?.services ?? []).map((s) => ({
          fragment: s.id.replace(/^#/, ''),
          type: s.type,
          serviceEndpoint: s.serviceEndpoint,
        })),
      })

      const resolved = await client.resolveDid(did)
      if (isKanonReadError(resolved)) throw new Error(`registered ${did} but could not read it back: ${resolved.message}`)
      const didDocument = toCredoDidDocument(resolved.didDocument)

      await agentContext.dependencyManager.resolve(DidRepository).save(
        agentContext,
        new DidRecord({
          did,
          role: DidDocumentRole.Created,
          didDocument,
          keys: [{ kmsKeyId: keyId, didDocumentRelativeKeyId: `#${KEY_FRAGMENT}` }],
          tags: { method: 'kanon', role: DidDocumentRole.Created },
        })
      )

      return {
        didDocumentMetadata: {},
        didRegistrationMetadata: { txHash, didStatus: status },
        didState: { state: 'finished', did, didDocument, secret: options.secret },
      }
    } catch (error) {
      return {
        didDocumentMetadata: {},
        didRegistrationMetadata: {},
        didState: { state: 'failed', reason: kanonErrorReason(error) },
      }
    }
  }

  /**
   * Key rotation (D1): a new Ed25519 key replaces `#key-1` and the services come from `didDocument.service`. Keys in
   * `didDocument` are ignored, and `alsoKnownAs` is refused. The contract allows it while the DID is PENDING or APPROVED.
   */
  public async update(agentContext: AgentContext, options: KanonDidUpdateOptions): Promise<DidUpdateResult> {
    try {
      const client = await rootWriter(agentContext)
      const parsed = parseDid(options.did)
      if (parsed === null) throw new KanonV2Error('invalidDid', `not a did:kanon org DID: ${options.did}`)
      if (parsed.vdr !== client.vdr) throw new KanonV2Error('wrongVdr', `${options.did} is not in the configured VDR ${client.vdr}`)
      const did = options.did

      if (options.didDocument.id !== did) throw new KanonV2Error('invalidDid', `didDocument.id ${options.didDocument.id} is not ${did}`)
      if (options.didDocument.alsoKnownAs !== undefined) {
        throw new KanonV2Error('unsupportedAlsoKnownAs', 'update cannot change alsoKnownAs. Leave it out of didDocument, the list on chain stays as it is')
      }
      const services = servicesOf(options.didDocument)

      const kms = agentContext.dependencyManager.resolve(Kms.KeyManagementApi)
      const { keyId, publicJwk } = await kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
      const publicKey = Kms.PublicJwk.fromPublicJwk(publicJwk).publicKey.publicKey
      const { txHash } = await client.updateDid(parsed.orgUuid, {
        keys: [{ fragment: KEY_FRAGMENT, type: 'Ed25519VerificationKey2020', publicKey }],
        relationships: { authentication: [KEY_FRAGMENT], assertionMethod: [KEY_FRAGMENT] },
        services,
      })

      const resolved = await client.resolveDid(did)
      if (isKanonReadError(resolved)) throw new Error(`updated ${did} but could not read it back: ${resolved.message}`)
      const didDocument = toCredoDidDocument(resolved.didDocument)

      const repository = agentContext.dependencyManager.resolve(DidRepository)
      const record = await repository.findCreatedDid(agentContext, did)
      if (record !== null) {
        record.didDocument = didDocument
        record.keys = [{ kmsKeyId: keyId, didDocumentRelativeKeyId: `#${KEY_FRAGMENT}` }]
        await repository.update(agentContext, record)
      } else {
        await repository.save(
          agentContext,
          new DidRecord({
            did,
            role: DidDocumentRole.Created,
            didDocument,
            keys: [{ kmsKeyId: keyId, didDocumentRelativeKeyId: `#${KEY_FRAGMENT}` }],
            tags: { method: 'kanon', role: DidDocumentRole.Created },
          })
        )
      }

      return {
        didDocumentMetadata: {},
        didRegistrationMetadata: { txHash },
        didState: { state: 'finished', did, didDocument },
      }
    } catch (error) {
      return {
        didDocumentMetadata: {},
        didRegistrationMetadata: {},
        didState: { state: 'failed', reason: kanonErrorReason(error) },
      }
    }
  }

  public async deactivate(_agentContext: AgentContext, _options: KanonDidDeactivateOptions): Promise<DidDeactivateResult> {
    return {
      didDocumentMetadata: {},
      didRegistrationMetadata: {},
      didState: { state: 'failed', reason: DID_STATUS_BY_GOVERNANCE },
    }
  }

  private async orgUuidFor(
    options: KanonDidCreateOptions,
    vdr: string,
    signerOrg: () => Promise<string>
  ): Promise<string> {
    const requested = options.options?.orgUuid
    if (options.did === undefined) return requested ?? (await signerOrg())
    const parsed = parseDid(options.did)
    if (parsed === null) throw new KanonV2Error('invalidDid', `not a did:kanon org DID: ${options.did}`)
    if (parsed.vdr !== vdr) throw new KanonV2Error('wrongVdr', `${options.did} is not in the configured VDR ${vdr}`)
    if (requested !== undefined && requested !== parsed.orgUuid) {
      throw new KanonV2Error('invalidDid', `${options.did} does not match options.orgUuid ${requested}`)
    }
    return parsed.orgUuid
  }
}

function unsupportedV1Service(type: string): KanonV2Error {
  return new KanonV2Error('unsupportedService', `${type} services need recipientKeys, which did:kanon does not store. Use DIDCommMessaging`)
}

function servicesOf(doc: Pick<Partial<DidDocument>, 'service'>): DidServiceInput[] {
  return (doc.service ?? []).map((s) => {
    if (DIDCOMM_V1_SERVICE_TYPES.includes(s.type)) throw unsupportedV1Service(s.type)
    if (typeof s.serviceEndpoint !== 'string') {
      throw new KanonV2Error('unsupportedService', `service ${s.id} needs a string serviceEndpoint`)
    }
    return { fragment: s.id.slice(s.id.indexOf('#') + 1), type: s.type, serviceEndpoint: s.serviceEndpoint }
  })
}

import type { AgentContext, DidResolutionResult, DidResolver, ParsedDid } from '@credo-ts/core'
import type { DidDocument as KanonDidDocument } from '@ajna-inc/kanon-sdk/v2'

import { isKanonReadError } from '@ajna-inc/kanon-sdk/v2'
import { DidCommV1Service, DidDocument, IndyAgentService, JsonTransformer } from '@credo-ts/core'

import { KanonClientService } from '../ledger'

export class KanonDidResolver implements DidResolver {
  public readonly supportedMethods = ['kanon']
  // DID and org status live in the metadata, so neither a cache nor a local record may answer.
  public readonly allowsCaching = false
  public readonly allowsLocalDidRecord = false

  public async resolve(agentContext: AgentContext, did: string, _parsed?: ParsedDid): Promise<DidResolutionResult> {
    try {
      const client = await agentContext.dependencyManager.resolve(KanonClientService).client()
      const result = await client.resolveDid(did)
      if (isKanonReadError(result)) {
        return failure(result.error === 'invalid' ? 'invalidDid' : result.error, result.message)
      }
      return {
        didDocument: toCredoDidDocument(result.didDocument),
        didDocumentMetadata: { ...result.didDocumentMetadata },
        didResolutionMetadata: { contentType: 'application/did+ld+json' },
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      agentContext.config.logger.error(`KanonDidResolver: error resolving ${did}: ${message}`)
      return failure('internalError', message)
    }
  }
}

function failure(error: string, message: string): DidResolutionResult {
  return { didDocument: null, didDocumentMetadata: {}, didResolutionMetadata: { error, message } }
}

export const DIDCOMM_V1_SERVICE_TYPES: readonly string[] = [DidCommV1Service.type, IndyAgentService.type]

// The chain stores only id, type and endpoint. Credo 0.6 refuses a DIDComm v1 service without recipientKeys, even an
// empty list, so those are left out instead of failing the whole DID.
export function toCredoDidDocument(doc: KanonDidDocument): DidDocument {
  const { service, ...rest } = doc
  const kept = service?.filter((s) => !DIDCOMM_V1_SERVICE_TYPES.includes(s.type))
  return JsonTransformer.fromJSON(kept === undefined ? rest : { ...rest, service: kept }, DidDocument)
}

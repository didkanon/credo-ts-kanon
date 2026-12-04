import type { AgentContext, DidResolutionResult, DidResolver, ParsedDid } from '@credo-ts/core'

import type { DidServiceEntry, DidDocument as KanonDidDocument } from '@ajna-inc/kanon-sdk/v2'

import { isKanonReadError } from '@ajna-inc/kanon-sdk/v2'
import { DidCommV1Service, DidDocument, DidDocumentService, IndyAgentService, JsonTransformer } from '@credo-ts/core'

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

// The chain stores only id, type and endpoint. Credo 0.5 validates DIDComm v1 services for recipientKeys and reads
// them for every did-communication service, so those resolve with an empty list instead of failing.
function toCredoService(service: DidServiceEntry): DidDocumentService {
  if (service.type === DidCommV1Service.type) return new DidCommV1Service({ ...service, recipientKeys: [] })
  if (service.type === IndyAgentService.type) return new IndyAgentService({ ...service, recipientKeys: [] })
  return new DidDocumentService(service)
}

export function toCredoDidDocument(doc: KanonDidDocument): DidDocument {
  const { service, ...rest } = doc
  const didDocument = JsonTransformer.fromJSON(rest, DidDocument)
  if (service !== undefined) didDocument.service = service.map(toCredoService)
  return didDocument
}

import type {
  AnonCredsCredentialDefinition,
  AnonCredsRegistry,
  GetCredentialDefinitionReturn,
  GetRevocationRegistryDefinitionReturn,
  GetRevocationStatusListReturn,
  GetSchemaReturn,
  RegisterCredentialDefinitionOptions,
  RegisterCredentialDefinitionReturn,
  RegisterRevocationRegistryDefinitionOptions,
  RegisterRevocationRegistryDefinitionReturn,
  RegisterRevocationStatusListOptions,
  RegisterRevocationStatusListReturn,
  RegisterSchemaOptions,
  RegisterSchemaReturn,
} from '@credo-ts/anoncreds'
import type { AgentContext } from '@credo-ts/core'
import type { KanonReadError, KanonV2Client } from '@ajna-inc/kanon-sdk/v2'

import { KANON_REVOC_DEF_TYPE, isKanonReadError } from '@ajna-inc/kanon-sdk/v2'

import { KanonClientService, kanonErrorReason, rootWriter } from '../../ledger'

export const KANON_REVOCATION_NOT_SUPPORTED = `not supported, did:kanon uses ${KANON_REVOC_DEF_TYPE}`

const NOT_SUPPORTED = { error: 'notSupported', message: KANON_REVOCATION_NOT_SUPPORTED }

interface ResolutionError {
  resolutionMetadata: { error: string; message: string }
}

function resolutionError(e: KanonReadError | unknown): ResolutionError {
  if (isKanonReadError(e)) {
    return { resolutionMetadata: { error: e.error === 'invalidDid' ? 'invalid' : e.error, message: e.message } }
  }
  return { resolutionMetadata: { error: 'internalError', message: e instanceof Error ? e.message : String(e) } }
}

export class KanonAnonCredsRegistry implements AnonCredsRegistry {
  public readonly methodName = 'kanon'
  public readonly supportedIdentifier = /^did:kanon:/
  // Metadata carries live authorization and status, which must never be served from a cache or a local record.
  public readonly allowsCaching = false
  public readonly allowsLocalRecord = false

  private async reader(agentContext: AgentContext): Promise<KanonV2Client> {
    return agentContext.dependencyManager.resolve(KanonClientService).client()
  }

  private async writer(agentContext: AgentContext): Promise<KanonV2Client> {
    return rootWriter(agentContext)
  }

  public async getSchema(agentContext: AgentContext, schemaId: string): Promise<GetSchemaReturn> {
    try {
      const r = await (await this.reader(agentContext)).getSchema(schemaId)
      if (isKanonReadError(r)) return { schemaId, schemaMetadata: {}, ...resolutionError(r) }
      return { schemaId, schema: r.schema, schemaMetadata: r.schemaMetadata, resolutionMetadata: {} }
    } catch (error) {
      return { schemaId, schemaMetadata: {}, ...resolutionError(error) }
    }
  }

  public async registerSchema(agentContext: AgentContext, options: RegisterSchemaOptions): Promise<RegisterSchemaReturn> {
    const { schema } = options
    try {
      const { schemaId, txHash } = await (await this.writer(agentContext)).registerOrgSchema(schema)
      return {
        schemaState: { state: 'finished', schema, schemaId },
        registrationMetadata: { txHash },
        schemaMetadata: {},
      }
    } catch (error) {
      return {
        schemaState: { state: 'failed', schema, reason: kanonErrorReason(error) },
        registrationMetadata: {},
        schemaMetadata: {},
      }
    }
  }

  public async getCredentialDefinition(
    agentContext: AgentContext,
    credentialDefinitionId: string
  ): Promise<GetCredentialDefinitionReturn> {
    try {
      const r = await (await this.reader(agentContext)).getCredentialDefinition(credentialDefinitionId)
      if (isKanonReadError(r)) return { credentialDefinitionId, credentialDefinitionMetadata: {}, ...resolutionError(r) }
      return {
        credentialDefinitionId,
        credentialDefinition: r.credentialDefinition as unknown as AnonCredsCredentialDefinition,
        credentialDefinitionMetadata: r.credentialDefinitionMetadata,
        resolutionMetadata: {},
      }
    } catch (error) {
      return { credentialDefinitionId, credentialDefinitionMetadata: {}, ...resolutionError(error) }
    }
  }

  public async registerCredentialDefinition(
    agentContext: AgentContext,
    options: RegisterCredentialDefinitionOptions
  ): Promise<RegisterCredentialDefinitionReturn> {
    const { credentialDefinition } = options
    try {
      const registered = await (await this.writer(agentContext)).registerCredentialDefinition({
        issuerId: credentialDefinition.issuerId,
        schemaId: credentialDefinition.schemaId,
        tag: credentialDefinition.tag,
        type: credentialDefinition.type,
        value: credentialDefinition.value as unknown as Record<string, unknown>,
        revocable: options.options?.kanonRevocable === true,
      })
      const { credentialDefinitionId, revocationRegistryDefinitionId, txHash } = registered
      return {
        credentialDefinitionState: { state: 'finished', credentialDefinition, credentialDefinitionId },
        registrationMetadata: { txHash, ...(revocationRegistryDefinitionId === undefined ? {} : { revocationRegistryDefinitionId }) },
        credentialDefinitionMetadata: {},
      }
    } catch (error) {
      return {
        credentialDefinitionState: { state: 'failed', credentialDefinition, reason: kanonErrorReason(error) },
        registrationMetadata: {},
        credentialDefinitionMetadata: {},
      }
    }
  }

  public async getRevocationRegistryDefinition(
    _agentContext: AgentContext,
    revocationRegistryDefinitionId: string
  ): Promise<GetRevocationRegistryDefinitionReturn> {
    return { revocationRegistryDefinitionId, revocationRegistryDefinitionMetadata: {}, resolutionMetadata: NOT_SUPPORTED }
  }

  public async registerRevocationRegistryDefinition(
    _agentContext: AgentContext,
    options: RegisterRevocationRegistryDefinitionOptions
  ): Promise<RegisterRevocationRegistryDefinitionReturn> {
    return {
      revocationRegistryDefinitionState: {
        state: 'failed',
        revocationRegistryDefinition: options.revocationRegistryDefinition,
        reason: KANON_REVOCATION_NOT_SUPPORTED,
      },
      registrationMetadata: {},
      revocationRegistryDefinitionMetadata: {},
    }
  }

  public async getRevocationStatusList(
    _agentContext: AgentContext,
    _revocationRegistryId: string,
    _timestamp: number
  ): Promise<GetRevocationStatusListReturn> {
    return { revocationStatusListMetadata: {}, resolutionMetadata: NOT_SUPPORTED }
  }

  public async registerRevocationStatusList(
    _agentContext: AgentContext,
    options: RegisterRevocationStatusListOptions
  ): Promise<RegisterRevocationStatusListReturn> {
    return {
      revocationStatusListState: { state: 'failed', revocationStatusList: options.revocationStatusList, reason: KANON_REVOCATION_NOT_SUPPORTED },
      registrationMetadata: {},
      revocationStatusListMetadata: {},
    }
  }
}

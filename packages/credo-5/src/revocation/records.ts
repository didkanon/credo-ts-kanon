import type { AgentContext } from '@credo-ts/core'
import type { GenericRecord } from '@credo-ts/core/build/modules/generic-records/repository/GenericRecord'

// Credo 0.5 does not export the generic records module from its index.
import { GenericRecordsApi } from '@credo-ts/core/build/modules/generic-records'

export const KANON_REVOCATION_RECORD_VERSION = 'kanon/revocation/v1'
export const KANON_REVOCATION_CREDENTIAL_METADATA_KEY = '_kanon/revocation'

export type KanonCredentialRevocationState = 'requested' | 'activating' | 'active' | 'revoked' | 'failed'

/** One per credential request for a Kanon revocable cred def. Kept in the wallet, so it is part of wallet export. */
export interface KanonRevocationRecordContent {
  version: typeof KANON_REVOCATION_RECORD_VERSION
  credDefId: string
  linkSecretId: string
  /** Decimal. Secret: with the link secret it opens the holder commitment. */
  blind: string
  commitment: string
  requestNonce: string
  startBlock: number
  /** The activation start block at request time. Activation restarts from here when a stored index proves wrong. */
  issuedStartBlock?: number
  state: KanonCredentialRevocationState
  credentialId?: string
  storedAt?: number
  attrNames?: string[]
  encodedValues?: Record<string, string>
  leaf?: string
  leafIndex?: number
  circuit?: number
  syncedBlock?: number
  root?: string
  revEpoch?: number
  /** A rescan from the request block found no live slot for the leaf, so the stored revoked index stands. */
  revokedConfirmed?: boolean
  error?: string
}

export interface KanonRevocationRecord {
  id: string
  content: KanonRevocationRecordContent
}

type Tags = { [key: string]: string; [key: number]: never }

function tagsOf(content: KanonRevocationRecordContent): Tags {
  const tags: Tags = {
    kanonRevocation: KANON_REVOCATION_RECORD_VERSION,
    credDefId: content.credDefId,
    requestNonce: content.requestNonce,
    state: content.state,
  }
  if (content.credentialId !== undefined) tags.credentialId = content.credentialId
  return tags
}

function fromGeneric(record: GenericRecord): KanonRevocationRecord {
  return { id: record.id, content: record.content as unknown as KanonRevocationRecordContent }
}

function api(agentContext: AgentContext): GenericRecordsApi {
  return agentContext.dependencyManager.resolve(GenericRecordsApi)
}

export async function saveRevocationRecord(agentContext: AgentContext, content: KanonRevocationRecordContent): Promise<KanonRevocationRecord> {
  const record = await api(agentContext).save({ content: { ...content }, tags: tagsOf(content) })
  return fromGeneric(record)
}

export async function updateRevocationRecord(agentContext: AgentContext, record: KanonRevocationRecord): Promise<void> {
  const generic = await api(agentContext).findById(record.id)
  if (generic === null) throw new Error(`kanon revocation record ${record.id} is gone`)
  generic.content = { ...record.content }
  generic.setTags(tagsOf(record.content))
  await api(agentContext).update(generic)
}

export async function deleteRevocationRecord(agentContext: AgentContext, record: KanonRevocationRecord): Promise<void> {
  await api(agentContext).deleteById(record.id)
}

export async function findRevocationRecords(agentContext: AgentContext, query: Tags): Promise<KanonRevocationRecord[]> {
  const found = await api(agentContext).findAllByQuery({ kanonRevocation: KANON_REVOCATION_RECORD_VERSION, ...query })
  return found.map(fromGeneric)
}

export async function findRevocationRecord(agentContext: AgentContext, query: Tags): Promise<KanonRevocationRecord | null> {
  const found = await findRevocationRecords(agentContext, query)
  if (found.length > 1) throw new Error(`more than one kanon revocation record matches ${JSON.stringify(query)}`)
  return found[0] ?? null
}

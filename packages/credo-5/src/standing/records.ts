import type { KanonIssuerStanding } from './standing'
import type { AgentContext } from '@credo-ts/core'

import { GenericRecordsApi } from '@credo-ts/core/build/modules/generic-records'

export const KANON_OFFER_STANDING_RECORD_VERSION = 'kanon/offerStanding/v1'

type Tags = { [key: string]: string; [key: number]: never }

function tagsOf(credentialExchangeRecordId: string): Tags {
  return { kanonOfferStanding: KANON_OFFER_STANDING_RECORD_VERSION, credentialExchangeRecordId }
}

function api(agentContext: AgentContext): GenericRecordsApi {
  return agentContext.dependencyManager.resolve(GenericRecordsApi)
}

/** Kept apart from the exchange record, which credo rewrites whole on auto accept. */
export async function saveOfferStanding(
  agentContext: AgentContext,
  credentialExchangeRecordId: string,
  standing: KanonIssuerStanding
): Promise<void> {
  const tags = tagsOf(credentialExchangeRecordId)
  const [existing] = await api(agentContext).findAllByQuery(tags)
  if (existing === undefined) {
    await api(agentContext).save({ content: { ...standing }, tags })
    return
  }
  existing.content = { ...standing }
  await api(agentContext).update(existing)
}

export async function findOfferStanding(agentContext: AgentContext, credentialExchangeRecordId: string): Promise<KanonIssuerStanding | null> {
  const [found] = await api(agentContext).findAllByQuery(tagsOf(credentialExchangeRecordId))
  return found === undefined ? null : (found.content as unknown as KanonIssuerStanding)
}

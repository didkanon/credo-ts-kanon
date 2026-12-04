import type { KanonCredentialRevocationState } from '../../revocation/records'
import type {
  AnonCredsCredentialsForProofRequest,
  AnonCredsDidCommProofFormat,
  AnonCredsProofRequest,
  AnonCredsSelectedCredentials,
} from '@credo-ts/anoncreds'
import type { AgentContext } from '@credo-ts/core'
import type {
  DidCommFormatCreateRequestOptions,
  DidCommProofFormatAcceptProposalOptions,
  DidCommProofFormatAcceptRequestOptions,
  DidCommProofFormatAutoRespondProposalOptions,
  DidCommProofFormatAutoRespondRequestOptions,
  DidCommProofFormatCreateReturn,
  DidCommProofFormatGetCredentialsForRequestOptions,
  DidCommProofFormatGetCredentialsForRequestReturn,
  DidCommProofFormatSelectCredentialsForRequestOptions,
  DidCommProofFormatSelectCredentialsForRequestReturn,
} from '@credo-ts/didcomm'

import { KanonRevocationError, NONREV_REFERENT } from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsDidCommProofFormatService } from '@credo-ts/anoncreds'
import { CredoError, JsonEncoder } from '@credo-ts/core'
import { DidCommAttachment, DidCommAttachmentData } from '@credo-ts/didcomm'

import { PENDING_NONREV_VALUE, hasNonRevReferent, withNonRevReferent, withoutNonRevReferent } from '../../revocation/proofRequest'
import { findRevocationRecord } from '../../revocation/records'

type Format = AnonCredsDidCommProofFormat

function rebuiltAttachment(attachment: DidCommAttachment, request: AnonCredsProofRequest): DidCommAttachment {
  return new DidCommAttachment({
    id: attachment.id,
    mimeType: 'application/json',
    data: new DidCommAttachmentData({ base64: JsonEncoder.toBase64(request) }),
  })
}

function strippedAttachment(attachment: DidCommAttachment): DidCommAttachment {
  const request = attachment.getDataAsJson<AnonCredsProofRequest>()
  return rebuiltAttachment(attachment, { ...request, requested_attributes: withoutNonRevReferent(request.requested_attributes ?? {}) })
}

function withPendingNonRev(request: AnonCredsProofRequest, selected: AnonCredsSelectedCredentials): AnonCredsSelectedCredentials {
  if (!hasNonRevReferent(request.requested_attributes ?? {})) return selected
  const { [NONREV_REFERENT]: _attribute, ...attributes } = selected.attributes
  return {
    ...selected,
    attributes,
    selfAttestedAttributes: { ...selected.selfAttestedAttributes, [NONREV_REFERENT]: PENDING_NONREV_VALUE },
  }
}

interface Match {
  credentialId: string
  revoked?: boolean
}

const RANK: Record<KanonCredentialRevocationState, number> = { active: 0, activating: 1, requested: 1, failed: 1, revoked: 2 }

/**
 * Sets `revoked` on KNR-2 credentials from their stored state, which stock Credo leaves undefined, and moves live
 * ones first. The stock order (newest first) stays within each rank. No chain read: `createProof` syncs anyway.
 */
async function withKanonRevocationState(
  agentContext: AgentContext,
  found: AnonCredsCredentialsForProofRequest,
  filterRevoked: boolean
): Promise<AnonCredsCredentialsForProofRequest> {
  const states = new Map<string, Promise<KanonCredentialRevocationState | undefined>>()
  const stateOf = (credentialId: string): Promise<KanonCredentialRevocationState | undefined> => {
    let state = states.get(credentialId)
    if (state === undefined) {
      state = findRevocationRecord(agentContext, { credentialId }).then((r) => r?.content.state)
      states.set(credentialId, state)
    }
    return state
  }
  const order = async <T extends Match>(matches: T[]): Promise<T[]> => {
    const ranked = await Promise.all(
      matches.map(async (m) => {
        const state = await stateOf(m.credentialId)
        const match = state === undefined ? m : { ...m, revoked: state === 'revoked' }
        return { match, rank: match.revoked === true ? RANK.revoked : state === undefined ? RANK.active : RANK[state] }
      })
    )
    const sorted = ranked.sort((a, b) => a.rank - b.rank).map((r) => r.match)
    return filterRevoked ? sorted.filter((m) => m.revoked !== true) : sorted
  }
  const each = async <T extends Match>(byReferent: Record<string, T[]>): Promise<Record<string, T[]>> =>
    Object.fromEntries(await Promise.all(Object.entries(byReferent).map(async ([referent, matches]) => [referent, await order(matches)] as const)))
  return { attributes: await each(found.attributes), predicates: await each(found.predicates) }
}

function firstUsable<T extends Match>(kind: 'attributes' | 'predicates', referent: string, matches: T[], filterRevoked: boolean): T {
  const usable = filterRevoked ? matches.filter((m) => m.revoked !== true) : matches
  if (usable.length > 0) return usable[0]
  if (matches.length > 0) throw new KanonRevocationError('credential_revoked', `every credential that matches ${referent} is revoked`)
  throw new CredoError(`Unable to automatically select requested ${kind}.`)
}

/**
 * The AnonCreds proof format with the KNR-2 `kanon_nonrev` referent (REVOCATION.md section 6 step 5). Register it in
 * `DidCommProofV2Protocol({ proofFormats: [new KanonAnonCredsProofFormatService()] })`. The wrapped holder service
 * replaces the pending value with the proof.
 */
export class KanonAnonCredsProofFormatService extends AnonCredsDidCommProofFormatService {
  public override async createRequest(
    agentContext: AgentContext,
    options: DidCommFormatCreateRequestOptions<Format>
  ): Promise<DidCommProofFormatCreateReturn> {
    const anoncreds = options.proofFormats.anoncreds
    if (anoncreds === undefined) return super.createRequest(agentContext, options)
    return super.createRequest(agentContext, {
      ...options,
      proofFormats: {
        ...options.proofFormats,
        anoncreds: { ...anoncreds, requested_attributes: withNonRevReferent(anoncreds.requested_attributes ?? {}) },
      },
    })
  }

  /** Stock `acceptProposal` copies the proposal, which never has `kanon_nonrev`, so VER-002 would always fail. */
  public override async acceptProposal(agentContext: AgentContext, options: DidCommProofFormatAcceptProposalOptions<Format>): Promise<DidCommProofFormatCreateReturn> {
    const created = await super.acceptProposal(agentContext, options)
    const request = created.attachment.getDataAsJson<AnonCredsProofRequest>()
    return {
      ...created,
      attachment: rebuiltAttachment(created.attachment, { ...request, requested_attributes: withNonRevReferent(request.requested_attributes ?? {}) }),
    }
  }

  // A proposal never carries kanon_nonrev and the request always does, so both compare without it.
  public override async shouldAutoRespondToProposal(agentContext: AgentContext, options: DidCommProofFormatAutoRespondProposalOptions): Promise<boolean> {
    return super.shouldAutoRespondToProposal(agentContext, {
      ...options,
      proposalAttachment: strippedAttachment(options.proposalAttachment),
      requestAttachment: strippedAttachment(options.requestAttachment),
    })
  }

  public override async shouldAutoRespondToRequest(agentContext: AgentContext, options: DidCommProofFormatAutoRespondRequestOptions): Promise<boolean> {
    return super.shouldAutoRespondToRequest(agentContext, {
      ...options,
      proposalAttachment: strippedAttachment(options.proposalAttachment),
      requestAttachment: strippedAttachment(options.requestAttachment),
    })
  }

  /**
   * Stock matching plus KNR-2 state: live credentials come first, revoked ones are flagged and dropped unless
   * `filterByNonRevocationRequirements` is false.
   */
  public override async getCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatGetCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatGetCredentialsForRequestReturn<Format>> {
    const filterRevoked = options.proofFormats?.anoncreds?.filterByNonRevocationRequirements ?? true
    const found = await super.getCredentialsForRequest(agentContext, {
      ...options,
      requestAttachment: strippedAttachment(options.requestAttachment),
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    return withKanonRevocationState(agentContext, found, filterRevoked)
  }

  /** Stock selection reads its own matches, so it never sees KNR-2 state. This picks from the Kanon-aware list instead. */
  public override async selectCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatSelectCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatSelectCredentialsForRequestReturn<Format>> {
    const filterRevoked = options.proofFormats?.anoncreds?.filterByNonRevocationRequirements ?? true
    const found = await this.getCredentialsForRequest(agentContext, {
      proofRecord: options.proofRecord,
      requestAttachment: options.requestAttachment,
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    const selected: AnonCredsSelectedCredentials = { attributes: {}, predicates: {}, selfAttestedAttributes: {} }
    for (const [referent, matches] of Object.entries(found.attributes)) {
      selected.attributes[referent] = firstUsable('attributes', referent, matches, filterRevoked)
    }
    for (const [referent, matches] of Object.entries(found.predicates)) {
      selected.predicates[referent] = firstUsable('predicates', referent, matches, filterRevoked)
    }
    return withPendingNonRev(options.requestAttachment.getDataAsJson<AnonCredsProofRequest>(), selected)
  }

  public override async acceptRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatAcceptRequestOptions<Format>
  ): Promise<DidCommProofFormatCreateReturn> {
    const request = options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()
    const selected =
      options.proofFormats?.anoncreds ??
      (await this.selectCredentialsForRequest(agentContext, {
        proofRecord: options.proofRecord,
        requestAttachment: options.requestAttachment,
        proofFormats: { anoncreds: { filterByNonRevocationRequirements: true } },
      }))
    return super.acceptRequest(agentContext, { ...options, proofFormats: { anoncreds: withPendingNonRev(request, selected) } })
  }
}

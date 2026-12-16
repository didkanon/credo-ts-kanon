import type { KanonRevocationRecordContent } from '../../revocation/records'
import type {
  AnonCredsCredentialsForProofRequest,
  AnonCredsDidCommProofFormat,
  AnonCredsProof,
  AnonCredsProofRequest,
  AnonCredsSelectedCredentials,
} from '@credo-ts/anoncreds'
import type { AgentContext, DependencyManager } from '@credo-ts/core'
import type {
  DidCommFormatCreateRequestOptions,
  DidCommInboundMessageContext,
  DidCommProofExchangeRecord,
  DidCommProofFormatAcceptProposalOptions,
  DidCommProofFormatAcceptRequestOptions,
  DidCommProofFormatAutoRespondProposalOptions,
  DidCommProofFormatAutoRespondRequestOptions,
  DidCommProofFormatCreateReturn,
  DidCommProofFormatGetCredentialsForRequestOptions,
  DidCommProofFormatGetCredentialsForRequestReturn,
  DidCommProofFormatProcessOptions,
  DidCommProofFormatProcessPresentationOptions,
  DidCommProofFormatSelectCredentialsForRequestOptions,
  DidCommProofFormatSelectCredentialsForRequestReturn,
} from '@credo-ts/didcomm'

import {
  KanonRevocationError,
  NONREV_REFERENT,
  NOW,
  nonRevocationAsOf,
  pastDateCredDefs,
  prepareNonRevocationRequest,
} from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsDidCommProofFormatService } from '@credo-ts/anoncreds'
import { CredoError, JsonEncoder } from '@credo-ts/core'
import {
  DidCommAttachment,
  DidCommAttachmentData,
  DidCommAutoAcceptProof,
  DidCommMessageHandlerRegistry,
  DidCommPresentationProblemReportReason,
  DidCommPresentationV2ProblemReportMessage,
  DidCommProofState,
  DidCommProofsModuleConfig,
} from '@credo-ts/didcomm'

import { KanonModuleConfig } from '../../KanonModuleConfig'
import { PENDING_NONREV_VALUE, receivedAsOf, withoutNonRevReferent } from '../../revocation/proofRequest'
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
  return rebuiltAttachment(attachment, withoutNonRevReferent(attachment.getDataAsJson<AnonCredsProofRequest>()))
}

function unixSeconds(date: Date): number {
  return Math.floor(date.getTime() / 1000)
}

function isDated(asOf: bigint | undefined): asOf is bigint {
  return asOf !== undefined && asOf !== NOW
}

function withPendingNonRev(request: AnonCredsProofRequest, selected: AnonCredsSelectedCredentials): AnonCredsSelectedCredentials {
  if (nonRevocationAsOf(request) === undefined) return selected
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

type Standing = 'live' | 'unknown' | 'not_issued_yet' | 'credential_revoked'

const RANK: Record<Standing, number> = { live: 0, unknown: 1, not_issued_yet: 2, credential_revoked: 2 }

interface RankedMatch<T> {
  match: T
  standing: Standing
}

type RankedMatches<T> = Record<string, RankedMatch<T>[]>

interface RankedCredentials {
  attributes: RankedMatches<AnonCredsCredentialsForProofRequest['attributes'][string][number]>
  predicates: RankedMatches<AnonCredsCredentialsForProofRequest['predicates'][string][number]>
}

function standingAt({ issuedAt, revokedAt }: KanonRevocationRecordContent, asOf: bigint): Standing {
  if (issuedAt === undefined) return 'unknown'
  if (asOf < BigInt(issuedAt)) return 'not_issued_yet'
  return revokedAt !== undefined && asOf >= BigInt(revokedAt) ? 'credential_revoked' : 'live'
}

/**
 * Sets `revoked` on KNR-2 credentials from their stored state, which stock Credo leaves undefined, and moves the ones
 * that were live at `asOf` first. The stock order (newest first) stays within each rank. No chain read: `createProof`
 * syncs anyway.
 */
async function rankByStanding(agentContext: AgentContext, found: AnonCredsCredentialsForProofRequest, asOf: bigint): Promise<RankedCredentials> {
  const contents = new Map<string, Promise<KanonRevocationRecordContent | undefined>>()
  const contentOf = (credentialId: string): Promise<KanonRevocationRecordContent | undefined> => {
    let content = contents.get(credentialId)
    if (content === undefined) {
      content = findRevocationRecord(agentContext, { credentialId }).then((r) => r?.content)
      contents.set(credentialId, content)
    }
    return content
  }
  const order = async <T extends Match>(matches: T[]): Promise<RankedMatch<T>[]> => {
    const ranked = await Promise.all(
      matches.map(async (match): Promise<RankedMatch<T>> => {
        const content = await contentOf(match.credentialId)
        if (content === undefined) return { match, standing: match.revoked === true ? 'credential_revoked' : 'live' }
        return { match: { ...match, revoked: content.state === 'revoked' }, standing: standingAt(content, asOf) }
      })
    )
    return ranked.sort((a, b) => RANK[a.standing] - RANK[b.standing])
  }
  const each = async <T extends Match>(byReferent: Record<string, T[]>): Promise<RankedMatches<T>> =>
    Object.fromEntries(await Promise.all(Object.entries(byReferent).map(async ([referent, matches]) => [referent, await order(matches)] as const)))
  return { attributes: await each(found.attributes), predicates: await each(found.predicates) }
}

function isUsable({ standing }: RankedMatch<unknown>): boolean {
  return RANK[standing] < RANK.credential_revoked
}

function matchesOf<T>(byReferent: RankedMatches<T>, filterRevoked: boolean): Record<string, T[]> {
  return Object.fromEntries(
    Object.entries(byReferent).map(([referent, ranked]) => [referent, (filterRevoked ? ranked.filter(isUsable) : ranked).map((r) => r.match)])
  )
}

function firstUsable<T>(kind: 'attributes' | 'predicates', referent: string, ranked: RankedMatch<T>[], asOf: bigint, filterRevoked: boolean): T {
  const first = filterRevoked ? ranked.find(isUsable) : ranked[0]
  if (first !== undefined) return first.match
  if (ranked.length === 0) throw new CredoError(`Unable to automatically select requested ${kind}.`)
  if (asOf === NOW) throw new KanonRevocationError('credential_revoked', `every credential that matches ${referent} is revoked`)
  const code = ranked.some((r) => r.standing === 'credential_revoked') ? 'credential_revoked' : 'not_issued_yet'
  throw new KanonRevocationError(code, `every credential that matches ${referent} was revoked or not issued yet at ${asOf}`)
}

const refusals = new WeakMap<object, { proofRecord: DidCommProofExchangeRecord; reason: string }>()

// Fixed texts, because the holder error can name a wallet record id or a date.
function refusalText(code: string, dated: boolean): string | undefined {
  if (code === 'credential_revoked') return `the credential for this proof request ${dated ? 'was revoked at the requested time' : 'is revoked'}`
  if (code === 'not_issued_yet') return 'the credential for this proof request was not issued yet at the requested time'
  if (code === 'as_of_in_future') return 'the requested time is not in the past'
  return undefined
}

/** Credo's dispatcher sends `error.problemReport` on the connection. */
function withProblemReport(e: KanonRevocationError, text: string): KanonRevocationError {
  const problemReport = new DidCommPresentationV2ProblemReportMessage({
    description: { en: text, code: DidCommPresentationProblemReportReason.Abandoned },
  })
  return Object.assign(e, { problemReport })
}

/** An app that calls `acceptRequest` itself sends nothing, so only the dispatcher path, which sends the report, abandons. */
export async function abandonRefusedProofExchange(inbound: DidCommInboundMessageContext, next: () => Promise<void>): Promise<void> {
  try {
    await next()
  } catch (e) {
    const refusal = refusals.get(e as object)
    if (refusal !== undefined && inbound.connection !== undefined) await abandon(inbound.agentContext, refusal.proofRecord, refusal.reason)
    throw e
  }
}

async function abandon(agentContext: AgentContext, proofRecord: DidCommProofExchangeRecord, reason: string): Promise<void> {
  const protocol = agentContext.dependencyManager.resolve(DidCommProofsModuleConfig).proofProtocols.find((p) => p.version === proofRecord.protocolVersion)
  if (protocol === undefined) return
  proofRecord.errorMessage = reason
  await protocol.updateState(agentContext, proofRecord, DidCommProofState.Abandoned).catch((e: unknown) => {
    agentContext.config.logger.warn(`kanon: could not abandon proof exchange ${proofRecord.id}: ${e instanceof Error ? e.message : String(e)}`)
  })
}

export function registerRefusalMiddleware(dependencyManager: DependencyManager): void {
  if (!dependencyManager.isRegistered(DidCommMessageHandlerRegistry)) return
  const registry = dependencyManager.resolve(DidCommMessageHandlerRegistry)
  if (!registry.messageHandlerMiddlewares.includes(abandonRefusedProofExchange)) registry.registerMessageHandlerMiddleware(abandonRefusedProofExchange)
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
        anoncreds: prepareNonRevocationRequest(anoncreds, { asOf: nonRevocationAsOf(anoncreds) }),
      },
    })
  }

  /** Stock `acceptProposal` copies the proposal. A holder never chooses the date, so the request always asks about now. */
  public override async acceptProposal(agentContext: AgentContext, options: DidCommProofFormatAcceptProposalOptions<Format>): Promise<DidCommProofFormatCreateReturn> {
    const created = await super.acceptProposal(agentContext, options)
    const request = withoutNonRevReferent(created.attachment.getDataAsJson<AnonCredsProofRequest>())
    const prepared = prepareNonRevocationRequest(request, { nowSeconds: () => unixSeconds(options.proofRecord.createdAt) })
    return { ...created, attachment: rebuiltAttachment(created.attachment, prepared) }
  }

  /**
   * Refuses a request no holder can answer. A dated request is never accepted automatically, whatever the agent setting,
   * because the person has to see who asks about which moment.
   */
  public override async processRequest(agentContext: AgentContext, options: DidCommProofFormatProcessOptions): Promise<void> {
    await super.processRequest(agentContext, options)
    try {
      if (isDated(receivedAsOf(options.attachment.getDataAsJson<AnonCredsProofRequest>()))) {
        options.proofRecord.autoAcceptProof = DidCommAutoAcceptProof.Never
      }
    } catch (e) {
      if (!(e instanceof KanonRevocationError)) throw e
      agentContext.config.logger.warn(`kanon: proof request refused, ${e.code}: ${e.message}`)
      throw withProblemReport(e, 'the proof request asks for did:kanon non-revocation in a way that is not supported')
    }
  }

  /** The exchange's creation time is the request time, so a request for now can be answered later. */
  public override async processPresentation(agentContext: AgentContext, options: DidCommProofFormatProcessPresentationOptions): Promise<boolean> {
    if (!(await super.processPresentation(agentContext, options))) return false
    const request = options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()
    const failed = pastDateCredDefs(request, options.attachment.getDataAsJson<AnonCredsProof>(), unixSeconds(options.proofRecord.createdAt))
    if (failed.length === 0) return true
    agentContext.config.logger.warn(`kanon: VER-002 failed: ${failed.map((id) => `kanon_rev_past_date::${id}`).join('; ')}`)
    return agentContext.dependencyManager.resolve(KanonModuleConfig).authorizationCheck === 'warn'
  }

  // A proposal never carries kanon_nonrev and the request always does, so both compare without it. That hides
  // the date, so a dated request never answers or matches automatically.
  public override async shouldAutoRespondToProposal(agentContext: AgentContext, options: DidCommProofFormatAutoRespondProposalOptions): Promise<boolean> {
    if (isDated(nonRevocationAsOf(options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()))) return false
    return super.shouldAutoRespondToProposal(agentContext, {
      ...options,
      proposalAttachment: strippedAttachment(options.proposalAttachment),
      requestAttachment: strippedAttachment(options.requestAttachment),
    })
  }

  public override async shouldAutoRespondToRequest(agentContext: AgentContext, options: DidCommProofFormatAutoRespondRequestOptions): Promise<boolean> {
    if (isDated(nonRevocationAsOf(options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()))) return false
    return super.shouldAutoRespondToRequest(agentContext, {
      ...options,
      proposalAttachment: strippedAttachment(options.proposalAttachment),
      requestAttachment: strippedAttachment(options.requestAttachment),
    })
  }

  /**
   * Stock matching plus KNR-2 state: credentials live at the requested moment come first, revoked ones are flagged, and
   * those not live at that moment are dropped unless `filterByNonRevocationRequirements` is false.
   */
  public override async getCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatGetCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatGetCredentialsForRequestReturn<Format>> {
    const filterRevoked = options.proofFormats?.anoncreds?.filterByNonRevocationRequirements ?? true
    const { ranked } = await this.rankedCredentials(agentContext, options)
    return { attributes: matchesOf(ranked.attributes, filterRevoked), predicates: matchesOf(ranked.predicates, filterRevoked) }
  }

  /** Stock selection reads its own matches, so it never sees KNR-2 state. This picks from the Kanon-aware list instead. */
  public override async selectCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatSelectCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatSelectCredentialsForRequestReturn<Format>> {
    const filterRevoked = options.proofFormats?.anoncreds?.filterByNonRevocationRequirements ?? true
    const { ranked, asOf } = await this.rankedCredentials(agentContext, options)
    const selected: AnonCredsSelectedCredentials = { attributes: {}, predicates: {}, selfAttestedAttributes: {} }
    for (const [referent, matches] of Object.entries(ranked.attributes)) {
      selected.attributes[referent] = firstUsable('attributes', referent, matches, asOf, filterRevoked)
    }
    for (const [referent, matches] of Object.entries(ranked.predicates)) {
      selected.predicates[referent] = firstUsable('predicates', referent, matches, asOf, filterRevoked)
    }
    return withPendingNonRev(options.requestAttachment.getDataAsJson<AnonCredsProofRequest>(), selected)
  }

  public override async acceptRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatAcceptRequestOptions<Format>
  ): Promise<DidCommProofFormatCreateReturn> {
    const request = options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()
    const dated = isDated(nonRevocationAsOf(request))
    try {
      const selected =
        options.proofFormats?.anoncreds ??
        (await this.selectCredentialsForRequest(agentContext, {
          proofRecord: options.proofRecord,
          requestAttachment: options.requestAttachment,
          proofFormats: { anoncreds: { filterByNonRevocationRequirements: true } },
        }))
      return await super.acceptRequest(agentContext, { ...options, proofFormats: { anoncreds: withPendingNonRev(request, selected) } })
    } catch (e) {
      const text = e instanceof KanonRevocationError ? refusalText(e.code, dated) : undefined
      if (text === undefined) throw e
      const error = e as KanonRevocationError
      const reason = `${error.code}: ${error.message}`
      agentContext.config.logger.warn(`kanon: proof exchange ${options.proofRecord.id} refused, ${reason}`)
      refusals.set(error, { proofRecord: options.proofRecord, reason })
      throw withProblemReport(error, text)
    }
  }

  private async rankedCredentials(
    agentContext: AgentContext,
    options: { proofRecord: DidCommProofExchangeRecord; requestAttachment: DidCommAttachment }
  ): Promise<{ ranked: RankedCredentials; asOf: bigint }> {
    const asOf = nonRevocationAsOf(options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()) ?? NOW
    const found = await super.getCredentialsForRequest(agentContext, {
      proofRecord: options.proofRecord,
      requestAttachment: strippedAttachment(options.requestAttachment),
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    return { ranked: await rankByStanding(agentContext, found, asOf), asOf }
  }
}

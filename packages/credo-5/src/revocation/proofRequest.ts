import { KanonRevocationError, NONREV_REFERENT } from '@ajna-inc/kanon-sdk/v2'

export interface RequestedAttributeLike {
  name?: string
  names?: string[]
  restrictions?: unknown[]
}

export type RequestedAttributesLike = Record<string, RequestedAttributeLike>

export const NO_REVOCABLE_CREDENTIALS = 'none'
export const PENDING_NONREV_VALUE = 'pending'

function isExactNonRevReferent(attribute: RequestedAttributeLike | undefined): boolean {
  return (
    attribute !== undefined &&
    attribute.name === NONREV_REFERENT &&
    attribute.names === undefined &&
    (attribute.restrictions === undefined || attribute.restrictions.length === 0)
  )
}

/**
 * True when the request carries `kanon_nonrev` as `{ name: "kanon_nonrev" }` with no restrictions. Throws when
 * `kanon_nonrev` shows up in any other shape or under another referent, so the value never goes anywhere else.
 */
export function hasNonRevReferent(requested: RequestedAttributesLike): boolean {
  for (const [referent, attribute] of Object.entries(requested)) {
    const named = attribute.name === NONREV_REFERENT || (attribute.names ?? []).includes(NONREV_REFERENT)
    if (referent === NONREV_REFERENT ? !isExactNonRevReferent(attribute) : named) {
      throw new KanonRevocationError(
        'invalidRequest',
        `kanon_nonrev must be requested only as requested_attributes.kanon_nonrev = { name: "kanon_nonrev" } with no restrictions (referent ${referent})`
      )
    }
  }
  return requested[NONREV_REFERENT] !== undefined
}

export function withNonRevReferent<T extends RequestedAttributesLike>(requested: T): T {
  if (hasNonRevReferent(requested)) return { ...requested }
  return { ...requested, [NONREV_REFERENT]: { name: NONREV_REFERENT } }
}

export function withoutNonRevReferent<T extends RequestedAttributesLike>(requested: T): T {
  hasNonRevReferent(requested)
  const { [NONREV_REFERENT]: _dropped, ...rest } = requested
  return rest as T
}

/** Adds the KNR-2 referent a Kanon verifier needs (REVOCATION.md section 7, proof requests). */
export function prepareKanonProofRequest<T extends { requested_attributes?: RequestedAttributesLike }>(request: T): T {
  return { ...request, requested_attributes: withNonRevReferent(request.requested_attributes ?? {}) }
}

import { NONREV_REFERENT, NOW, type NonRevocationRequestLike, nonRevocationAsOf, refusePastDate } from '@ajna-inc/kanon-sdk/v2'

export const NO_REVOCABLE_CREDENTIALS = 'none'
export const PENDING_NONREV_VALUE = 'pending'

export function withoutNonRevReferent<T extends NonRevocationRequestLike>(request: T): T {
  const { [NONREV_REFERENT]: _dropped, ...rest } = request.requested_attributes ?? {}
  return { ...request, requested_attributes: rest }
}

/**
 * The moment a received request asks about: `NOW`, unix seconds, or undefined without `kanon_nonrev`. A holder does not
 * know when the request was made, only that a dated one was made after its date. So a `non_revoked` that ends before
 * that date is refused, and on a request for now the holder never refuses one, because a late request looks the same.
 */
export function receivedAsOf(request: NonRevocationRequestLike): bigint | undefined {
  const asOf = nonRevocationAsOf(request)
  if (asOf !== undefined && asOf !== NOW) refusePastDate(request, Number(asOf))
  return asOf
}

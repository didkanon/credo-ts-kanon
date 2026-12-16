import { KanonIdError, isKanonReadError, toKanonV2Error } from '@ajna-inc/kanon-sdk/v2'

const URL_RE = /\b(?:https?|wss?):\/\/[^\s"'<>()]+/gi

/** Every url in `text` cut to scheme, host and port, like ACA-Py `redact_url`. Hosted RPC urls carry API keys in the path, query or user info. */
export function redactUrls(text: string): string {
  return text.replace(URL_RE, (url) => {
    try {
      const u = new URL(url)
      return `${u.protocol}//${u.host}`
    } catch {
      return '[redacted url]'
    }
  })
}

/** Redacts urls in an error in place, including ethers' `info.requestUrl`, and returns it. */
export function redactError<T>(error: T): T {
  if (!(error instanceof Error)) return error
  error.message = redactUrls(error.message)
  if (error.stack !== undefined) error.stack = redactUrls(error.stack)
  const e = error as Error & { shortMessage?: unknown; info?: { requestUrl?: unknown } }
  if (typeof e.shortMessage === 'string') e.shortMessage = redactUrls(e.shortMessage)
  if (typeof e.info === 'object' && e.info !== null && typeof e.info.requestUrl === 'string') e.info.requestUrl = redactUrls(e.info.requestUrl)
  return error
}

export function redactResult<T>(result: T): T {
  return isKanonReadError(result) && typeof result.message === 'string' ? { ...result, message: redactUrls(result.message) } : result
}

export function kanonErrorReason(error: unknown): string {
  if (error instanceof KanonIdError) return `${error.code}: ${error.message}`
  const e = toKanonV2Error(error)
  return `${e.code}: ${e.message}`
}

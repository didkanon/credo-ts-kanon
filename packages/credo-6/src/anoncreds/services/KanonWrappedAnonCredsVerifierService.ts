import type { AnonCredsVerifierService, VerifyProofOptions, VerifyW3cPresentationOptions } from '@credo-ts/anoncreds'
import type { AgentContext } from '@credo-ts/core'
import type {
  AnonCredsPresentationLike,
  AnonCredsProofRequestLike,
  BlockHead,
  KanonV2Client,
  NonRevocationRequestLike,
  PresentedCredentialIds,
} from '@veridid/kanon-sdk/v2'

import { JsonTransformer } from '@credo-ts/core'
import {
  NONREV_REFERENT,
  NOW,
  decodeNonRevocationWire,
  headLagFailure,
  isKanonReadError,
  kanonCredentialIds,
  nonRevocationAsOf,
  parseObjectId,
  schemaBindingFailures,
  verifyNonRevocationPresentation,
} from '@veridid/kanon-sdk/v2'

import { KanonClientService } from '../../ledger'
import { kanonPoseidon } from '../../revocation/poseidon'

export const OriginalAnonCredsVerifierServiceSymbol = Symbol('OriginalAnonCredsVerifierService')

const KANON_PREFIX = 'did:kanon:'
const TRUSTED_DID_STATUS = new Set(['APPROVED', 'SUSPENDED', 'ARCHIVED'])

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** False only for a request about now or without `kanon_nonrev`. Any other must not pass when nothing revocable was checked. */
function asksPastDate(request: NonRevocationRequestLike): boolean {
  try {
    return (nonRevocationAsOf(request) ?? NOW) !== NOW
  } catch {
    return true
  }
}

/** Cred defs the holder itself declared revoked. Read apart from VER-002, which can fail before it gets to them. */
function declaredRevoked(presentation: AnonCredsPresentationLike): string[] {
  try {
    const { entries } = decodeNonRevocationWire(presentation.requested_proof.self_attested_attrs?.[NONREV_REFERENT] ?? '')
    return entries.flatMap((e) => ('revoked' in e ? [e.credDefId] : []))
  } catch {
    return []
  }
}

interface Ver001Outcome {
  ok: boolean
  head?: BlockHead
  authorizeAt?: (head: BlockHead) => Promise<string[]>
}

/** `credentialSchema` of each W3C credential, which the holder controls like `identifiers[i].schema_id`. */
function w3cCredentialIds(options: VerifyW3cPresentationOptions): PresentedCredentialIds[] {
  const json = (JsonTransformer.toJSON(options.presentation) ?? {}) as { verifiableCredential?: unknown }
  const vcs = Array.isArray(json.verifiableCredential) ? json.verifiableCredential : [json.verifiableCredential]
  const pairs: PresentedCredentialIds[] = []
  for (const vc of vcs) {
    const schema = (vc as { credentialSchema?: { definition?: unknown; schema?: unknown } } | undefined)?.credentialSchema
    if (typeof schema === 'object' && schema !== null) pairs.push({ credDefId: schema.definition ?? null, schemaId: schema.schema ?? null })
  }
  return pairs
}

/**
 * After the AnonCreds proof check passes: VER-001 (every did:kanon cred def authorized, its issuer DID trusted, its
 * VDR active and the presented schema id the one on chain) and then VER-002 (KNR-2 non-revocation for every
 * revocable did:kanon cred def, now or at the date in the saved request). Both run at one fresh head on the rpc url
 * that served it. Ids from other methods are left alone.
 */
export class KanonWrappedAnonCredsVerifierService implements AnonCredsVerifierService {
  public constructor(
    private readonly inner: AnonCredsVerifierService,
    private readonly clientService: KanonClientService
  ) {}

  public async verifyProof(agentContext: AgentContext, options: VerifyProofOptions): Promise<boolean> {
    if (!(await this.inner.verifyProof(agentContext, options))) return false
    const pairs: PresentedCredentialIds[] = [
      ...options.proof.identifiers.map((i) => ({ credDefId: i.cred_def_id, schemaId: i.schema_id ?? null })),
      ...Object.keys(options.credentialDefinitions).map((credDefId) => ({ credDefId })),
    ]
    const ver001 = await this.checkAuthorization(agentContext, pairs)
    if (!ver001.ok) return false
    if (!options.proof.identifiers.some((i) => i.cred_def_id.startsWith(KANON_PREFIX)) && !asksPastDate(options.proofRequest)) return true
    return this.checkNonRevocation(agentContext, options, ver001.head, ver001.authorizeAt)
  }

  public async verifyW3cPresentation(agentContext: AgentContext, options: VerifyW3cPresentationOptions): Promise<boolean> {
    if (!(await this.inner.verifyW3cPresentation(agentContext, options))) return false
    const pairs: PresentedCredentialIds[] = [
      ...w3cCredentialIds(options),
      ...Object.keys(options.credentialDefinitions).map((credDefId) => ({ credDefId })),
    ]
    const ver001 = await this.checkAuthorization(agentContext, pairs)
    if (!ver001.ok) return false
    const ids = [...new Set(pairs.map((p) => p.credDefId))].filter((id): id is string => typeof id === 'string')
    return this.refuseRevocableW3c(agentContext, ids, ver001.head)
  }

  private async connect(failures: string[], reason: string): Promise<KanonV2Client | undefined> {
    try {
      return await this.clientService.client()
    } catch (error) {
      failures.push(`${reason}kanon rpc unavailable: ${message(error)}`)
      return undefined
    }
  }

  private async checkAuthorization(agentContext: AgentContext, pairs: PresentedCredentialIds[]): Promise<Ver001Outcome> {
    const kanonPairs = kanonCredentialIds(pairs)
    if (kanonPairs.length === 0) return { ok: true }
    const kanonIds = [...new Set(kanonPairs.map((p) => p.credDefId))].filter((id): id is string => typeof id === 'string' && id.startsWith(KANON_PREFIX))

    const failures: string[] = []
    const client = await this.connect(failures, '')
    const head = client === undefined ? undefined : await this.freshHead(client, failures)
    if (client === undefined || head === undefined) return { ok: this.outcome(agentContext, 'VER-001', failures), head }
    const authorizeAt = (at: BlockHead): Promise<string[]> => this.authorizationFailures(client, kanonIds, kanonPairs, at)
    failures.push(...(await authorizeAt(head)))
    return { ok: this.outcome(agentContext, 'VER-001', failures), head, authorizeAt }
  }

  private async authorizationFailures(
    client: KanonV2Client,
    kanonIds: string[],
    kanonPairs: PresentedCredentialIds[],
    head: BlockHead
  ): Promise<string[]> {
    const results = await Promise.all(
      kanonIds.map(async (id) => {
        const parsed = parseObjectId(id)
        if (parsed === null || parsed.type !== 'CLAIM_DEF') return `${id}: not a did:kanon CLAIM_DEF id`
        try {
          const auth = await client.getCredDefAuthorization(id, head)
          if (isKanonReadError(auth)) return `${id}: ${auth.error}: ${auth.message}`
          if (!auth.vdrActive) return `${id}: VDR ${parsed.vdr} is not active`
          if (!auth.authorized || !TRUSTED_DID_STATUS.has(auth.did)) {
            return `${id}: not authorized (credDef ${auth.credDef}, issuerOrg ${auth.issuerOrg}, did ${auth.did}, schema ${auth.schema}, grant ${auth.grant}, schemaOwnerOrg ${auth.schemaOwnerOrg})`
          }
          return undefined
        } catch (error) {
          return `${id}: ${message(error)}`
        }
      })
    )
    return [...results.filter((r): r is string => r !== undefined), ...(await schemaBindingFailures(client, kanonPairs, head))]
  }

  // CLIENT-SPEC VER-001 rules 1 and 2: a lagging node can still show a governance REVOKED issuer as authorized.
  private async freshHead(client: KanonV2Client, failures: string[]): Promise<BlockHead | undefined> {
    let head: BlockHead
    try {
      head = await client.getLatestBlock()
    } catch (error) {
      failures.push(`kanon rpc head unavailable: ${message(error)}`)
      return undefined
    }
    const stale = headLagFailure(head)
    if (stale === undefined) return head
    failures.push(stale)
    return undefined
  }

  private async checkNonRevocation(
    agentContext: AgentContext,
    options: VerifyProofOptions,
    head?: BlockHead,
    authorizeAt?: (head: BlockHead) => Promise<string[]>
  ): Promise<boolean> {
    const failures: string[] = []
    let ok = false
    let sdkRevoked = false
    const presentation = options.proof as unknown as AnonCredsPresentationLike
    const client = await this.connect(failures, 'kanon_rev_rpc: ')
    if (client !== undefined) {
      try {
        const result = await verifyNonRevocationPresentation(
          client,
          await kanonPoseidon(this.clientService.config),
          options.proofRequest as unknown as AnonCredsProofRequestLike,
          presentation,
          { head, authorizeAt }
        )
        ok = result.ok
        if (!result.ok) {
          sdkRevoked = result.reason === 'kanon_revoked'
          failures.push(`${result.reason}::${result.credDefId}: ${result.message}`)
        }
      } catch (error) {
        failures.push(`kanon_rev_invalid: ${message(error)}`)
      }
    }
    if (ok) return true
    const revoked = declaredRevoked(presentation)
    if (!sdkRevoked && !asksPastDate(options.proofRequest)) failures.push(...revoked.map((id) => `kanon_revoked::${id}: the holder shared a revoked credential`))
    return this.outcome(agentContext, 'VER-002', failures, !sdkRevoked && revoked.length === 0)
  }

  // KNR-2 rides in the AnonCreds `kanon_nonrev` referent, which a W3C presentation cannot carry.
  private async refuseRevocableW3c(agentContext: AgentContext, credDefIds: string[], head?: BlockHead): Promise<boolean> {
    const kanonIds = [...new Set(credDefIds)].filter((id) => id.startsWith(KANON_PREFIX))
    if (kanonIds.length === 0) return true
    const failures: string[] = []
    const client = await this.connect(failures, 'kanon_rev_rpc: ')
    if (client !== undefined) {
      for (const id of kanonIds) {
        try {
          if ((await client.getRevocationOf(id, head)).revRegId !== null) {
            failures.push(`kanon_rev_missing::${id}: KNR-2 needs the anoncreds proof format, a W3C presentation has no kanon_nonrev`)
          }
        } catch (error) {
          failures.push(`kanon_rev_rpc::${id}: ${message(error)}`)
        }
      }
    }
    return this.outcome(agentContext, 'VER-002', failures)
  }

  private outcome(agentContext: AgentContext, check: 'VER-001' | 'VER-002', failures: string[], tolerable = true): boolean {
    if (failures.length === 0) return true
    const text = `KanonWrappedAnonCredsVerifierService: ${check} failed: ${failures.join('; ')}`
    if (this.clientService.config.authorizationCheck === 'warn' && tolerable) {
      agentContext.config.logger.warn(`${text} (accepted because authorizationCheck is 'warn')`)
      return true
    }
    agentContext.config.logger.warn(text)
    return false
  }
}

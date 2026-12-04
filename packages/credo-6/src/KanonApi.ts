import type { KanonCredentialRevocationStatus } from './revocation/KanonRevocationSyncService'
import type { KanonIssuerStanding } from './standing'

import { AgentContext, inject, injectable } from '@credo-ts/core'

import { KanonRevocationSyncService } from './revocation/KanonRevocationSyncService'
import { prepareKanonProofRequest } from './revocation/proofRequest'
import { KanonIssuerStandingService } from './standing'

export class KanonApi {
  public constructor(
    private readonly agentContext: AgentContext,
    private readonly sync: KanonRevocationSyncService,
    private readonly standing: KanonIssuerStandingService
  ) {}

  public prepareProofRequest<T extends { requested_attributes?: Record<string, { name?: string; names?: string[]; restrictions?: unknown[] }> }>(
    request: T
  ): T {
    return prepareKanonProofRequest(request)
  }

  /** `activating`, `active`, `revoked` or `failed` as last stored, or null for a credential with no KNR-2 record. */
  public async revocationStatus(credentialId: string): Promise<KanonCredentialRevocationStatus | null> {
    return this.sync.status(this.agentContext, credentialId)
  }

  /**
   * Reads the chain for one credential, or for every credential with a leaf, revoked ones included, when no id is
   * given. A failed read keeps the stored state and sets `syncError`, whose code `staleHead` means the Kanon RPC is behind.
   */
  public async syncRevocation(credentialId?: string): Promise<KanonCredentialRevocationStatus[]> {
    if (credentialId === undefined) return this.sync.refreshAll(this.agentContext, { includeRevoked: true })
    const status = await this.sync.refresh(this.agentContext, credentialId)
    return status === null ? [] : [status]
  }

  /**
   * Whether the issuer behind a did:kanon cred def may issue right now. Takes the cred def id or a stored AnonCreds
   * credential id, and returns null for a cred def that is not did:kanon. Informational only, verification ignores it.
   */
  public async getIssuerStanding(credDefIdOrCredentialId: string): Promise<KanonIssuerStanding | null> {
    return this.standing.standingOf(this.agentContext, credDefIdOrCredentialId)
  }

  /**
   * The issuer standing checked when this did:kanon offer arrived, read again when that check could not reach the
   * chain. Null for any other offer or while the check runs.
   */
  public async getOfferIssuerStanding(credentialExchangeRecordId: string): Promise<KanonIssuerStanding | null> {
    return this.standing.offerStanding(this.agentContext, credentialExchangeRecordId)
  }
}

// Decorators applied by hand because this package compiles without experimentalDecorators.
inject(AgentContext)(KanonApi, undefined, 0)
inject(KanonRevocationSyncService)(KanonApi, undefined, 1)
inject(KanonIssuerStandingService)(KanonApi, undefined, 2)
injectable()(KanonApi)

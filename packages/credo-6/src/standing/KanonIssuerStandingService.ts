import type { KanonIssuerNotAllowedEvent, KanonIssuerStanding } from './standing'
import type { AnonCredsHolderService } from '@credo-ts/anoncreds'
import type { AgentContext, AgentContextProvider } from '@credo-ts/core'
import type { DidCommCredentialStateChangedEvent } from '@credo-ts/didcomm'

import { AnonCredsHolderServiceSymbol } from '@credo-ts/anoncreds'
import { EventEmitter, InjectionSymbols } from '@credo-ts/core'
import { DidCommCredentialEventTypes, DidCommCredentialState, DidCommCredentialsApi } from '@credo-ts/didcomm'

import { KanonClientService } from '../ledger'

import { findOfferStanding, saveOfferStanding } from './records'
import { KanonEventTypes, isKanonCredDefId, readIssuerStanding } from './standing'

type OfferFormats = Record<string, { cred_def_id?: unknown } | undefined>

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

async function offeredCredDefId(agentContext: AgentContext, credentialExchangeRecordId: string): Promise<string | undefined> {
  const api = agentContext.dependencyManager.resolve(DidCommCredentialsApi)
  const offer = (await api.getFormatData(credentialExchangeRecordId)).offer as OfferFormats | undefined
  const id = offer?.anoncreds?.cred_def_id ?? offer?.indy?.cred_def_id
  return typeof id === 'string' ? id : undefined
}

/** Holder-side issuer standing. It only warns: offers stay acceptable and verification does not read it. */
export class KanonIssuerStandingService {
  private listener?: (event: DidCommCredentialStateChangedEvent) => Promise<void>

  public constructor(private readonly clientService: KanonClientService) {}

  public async standing(credentialDefinitionId: string): Promise<KanonIssuerStanding> {
    return readIssuerStanding(() => this.clientService.client(), credentialDefinitionId)
  }

  /** Takes a cred def id, or the id of a stored AnonCreds credential. Null when the cred def is not did:kanon. */
  public async standingOf(agentContext: AgentContext, credDefIdOrCredentialId: string): Promise<KanonIssuerStanding | null> {
    let credDefId = credDefIdOrCredentialId
    if (!credDefId.includes(':')) {
      const holder = agentContext.dependencyManager.resolve<AnonCredsHolderService>(AnonCredsHolderServiceSymbol)
      credDefId = (await holder.getCredential(agentContext, { id: credDefIdOrCredentialId })).credentialDefinitionId
    }
    return isKanonCredDefId(credDefId) ? this.standing(credDefId) : null
  }

  /** The stored standing of an offer. One stored as `unknown` is read again. */
  public async offerStanding(agentContext: AgentContext, credentialExchangeRecordId: string): Promise<KanonIssuerStanding | null> {
    const stored = await findOfferStanding(agentContext, credentialExchangeRecordId)
    if (stored?.status !== 'unknown') return stored
    return this.recheck(agentContext, credentialExchangeRecordId, stored.credentialDefinitionId)
  }

  /**
   * Checks a received did:kanon offer and stores the standing apart from the exchange. Emits KanonIssuerNotAllowed
   * only on a chain answer that the issuer may not issue, never when the chain could not be read.
   */
  public async checkOffer(agentContext: AgentContext, credentialExchangeRecordId: string): Promise<KanonIssuerStanding | null> {
    const credDefId = await offeredCredDefId(agentContext, credentialExchangeRecordId)
    if (credDefId === undefined || !isKanonCredDefId(credDefId)) return null
    return this.recheck(agentContext, credentialExchangeRecordId, credDefId)
  }

  private async recheck(agentContext: AgentContext, credentialExchangeRecordId: string, credDefId: string): Promise<KanonIssuerStanding> {
    const standing = await this.standing(credDefId)
    await saveOfferStanding(agentContext, credentialExchangeRecordId, standing)
    const reasons = standing.reasons.join(', ')
    if (standing.status === 'unknown') {
      agentContext.config.logger.warn(`kanon: could not check the issuer standing of credential offer ${credentialExchangeRecordId}: ${reasons}`)
    }
    if (standing.status !== 'notAllowed') return standing

    agentContext.config.logger.warn(`kanon: credential offer ${credentialExchangeRecordId} is from an issuer that may not issue now: ${reasons}`)
    agentContext.dependencyManager.resolve(EventEmitter).emit<KanonIssuerNotAllowedEvent>(agentContext, {
      type: KanonEventTypes.KanonIssuerNotAllowed,
      payload: { credentialExchangeRecordId, standing },
    })
    return standing
  }

  public start(rootContext: AgentContext): void {
    this.stop(rootContext)
    const listener = async (event: DidCommCredentialStateChangedEvent): Promise<void> => {
      const record = event.payload.credentialExchangeRecord
      if (record.state !== DidCommCredentialState.OfferReceived) return
      await this.inContext(rootContext, event.metadata.contextCorrelationId, (agentContext) => this.checkOffer(agentContext, record.id)).catch(
        (e: unknown) => rootContext.config.logger.warn(`kanon: issuer standing check of offer ${record.id} failed: ${message(e)}`)
      )
    }
    this.listener = listener
    rootContext.dependencyManager
      .resolve(EventEmitter)
      .on<DidCommCredentialStateChangedEvent>(DidCommCredentialEventTypes.DidCommCredentialStateChanged, listener)
  }

  public stop(rootContext: AgentContext): void {
    if (this.listener === undefined) return
    rootContext.dependencyManager
      .resolve(EventEmitter)
      .off<DidCommCredentialStateChangedEvent>(DidCommCredentialEventTypes.DidCommCredentialStateChanged, this.listener)
    this.listener = undefined
  }

  private async inContext<T>(rootContext: AgentContext, contextCorrelationId: string, run: (agentContext: AgentContext) => Promise<T>): Promise<T> {
    if (contextCorrelationId === rootContext.contextCorrelationId) return run(rootContext)
    const provider = rootContext.dependencyManager.resolve<AgentContextProvider>(InjectionSymbols.AgentContextProvider)
    const agentContext = await provider.getAgentContextForContextCorrelationId(contextCorrelationId)
    try {
      return await run(agentContext)
    } finally {
      await provider.endSessionForAgentContext(agentContext)
    }
  }
}

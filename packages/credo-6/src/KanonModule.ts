import type { AnonCredsHolderService, AnonCredsVerifierService } from '@credo-ts/anoncreds'
import type { AgentContext, DependencyManager, Module } from '@credo-ts/core'

import { AnonCredsHolderServiceSymbol, AnonCredsVerifierServiceSymbol } from '@credo-ts/anoncreds'

import { KanonApi } from './KanonApi'
import {
  KanonWrappedAnonCredsHolderService,
  KanonWrappedAnonCredsVerifierService,
  OriginalAnonCredsHolderServiceSymbol,
  OriginalAnonCredsVerifierServiceSymbol,
  registerRefusalMiddleware,
} from './anoncreds'
import { KanonModuleConfig, type KanonModuleConfigOptions } from './KanonModuleConfig'
import { KanonClientService } from './ledger'
import { KanonProverProvider } from './revocation/KanonProverProvider'
import { KanonRevocationSyncService } from './revocation/KanonRevocationSyncService'
import { KanonIssuerStandingService } from './standing'

export class KanonModule implements Module {
  public readonly config: KanonModuleConfig
  public readonly api = KanonApi

  public constructor(options: KanonModuleConfigOptions) {
    this.config = new KanonModuleConfig(options)
  }

  public register(dependencyManager: DependencyManager): void {
    const clientService = new KanonClientService(this.config)
    dependencyManager.registerInstance(KanonModuleConfig, this.config)
    dependencyManager.registerInstance(KanonClientService, clientService)
    dependencyManager.registerInstance(KanonRevocationSyncService, new KanonRevocationSyncService(clientService))
    dependencyManager.registerInstance(KanonProverProvider, new KanonProverProvider(this.config))
    dependencyManager.registerInstance(KanonIssuerStandingService, new KanonIssuerStandingService(clientService))
  }

  // Wrapping happens here because every module's register runs before any initialize, so AnonCredsModule's
  // bindings exist whatever the module order.
  public async initialize(agentContext: AgentContext): Promise<void> {
    const dm = agentContext.dependencyManager
    if (!dm.isRegistered(AnonCredsVerifierServiceSymbol) || !dm.isRegistered(AnonCredsHolderServiceSymbol)) {
      throw new Error('KanonModule needs AnonCredsModule to be registered on the same agent')
    }
    const clientService = dm.resolve(KanonClientService)
    const sync = dm.resolve(KanonRevocationSyncService)
    if (this.config.authorizationCheck === 'warn') {
      agentContext.config.logger.warn(
        "KanonModule: authorizationCheck is 'warn', so VER-001 (authorization) and VER-002 (revocation) failures are only logged and the presentation is accepted. Use it for tests only"
      )
    }

    const verifier = dm.resolve<AnonCredsVerifierService>(AnonCredsVerifierServiceSymbol)
    if (!(verifier instanceof KanonWrappedAnonCredsVerifierService)) {
      dm.registerInstance(OriginalAnonCredsVerifierServiceSymbol, verifier)
      dm.registerInstance(AnonCredsVerifierServiceSymbol, new KanonWrappedAnonCredsVerifierService(verifier, clientService))
    }

    const holder = dm.resolve<AnonCredsHolderService>(AnonCredsHolderServiceSymbol)
    if (!(holder instanceof KanonWrappedAnonCredsHolderService)) {
      dm.registerInstance(OriginalAnonCredsHolderServiceSymbol, holder)
      dm.registerInstance(
        AnonCredsHolderServiceSymbol,
        new KanonWrappedAnonCredsHolderService(holder, clientService, sync, dm.resolve(KanonProverProvider))
      )
    }

    registerRefusalMiddleware(dm)
    dm.resolve(KanonIssuerStandingService).start(agentContext)
  }

  // The sync starts here because Credo 0.6 runs every module's initialize before AskarModule opens the store.
  public async onInitializeContext(agentContext: AgentContext): Promise<void> {
    if (agentContext.isRootAgentContext) agentContext.dependencyManager.resolve(KanonRevocationSyncService).start(agentContext)
  }

  public async shutdown(agentContext: AgentContext): Promise<void> {
    agentContext.dependencyManager.resolve(KanonRevocationSyncService).stop()
    agentContext.dependencyManager.resolve(KanonIssuerStandingService).stop(agentContext)
    await agentContext.dependencyManager.resolve(KanonClientService).destroy()
  }
}

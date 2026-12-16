import type { AgentContext } from '@credo-ts/core'

import { KanonV2Client, KanonV2Error } from '@ajna-inc/kanon-sdk/v2'
import { Wallet } from 'ethers'

import { KanonModuleConfig } from '../KanonModuleConfig'

import { redactError, redactResult } from './errors'

/**
 * The client with every url in its errors and read error messages redacted, because those messages end up in logs
 * and in results returned to callers.
 */
function redacting(client: KanonV2Client): KanonV2Client {
  return new Proxy(client, {
    get(target, prop): unknown {
      const value: unknown = Reflect.get(target, prop, target)
      if (typeof value !== 'function') return value
      return (...args: unknown[]): unknown => {
        let out: unknown
        try {
          out = (value as (...a: unknown[]) => unknown).apply(target, args)
        } catch (e) {
          throw redactError(e)
        }
        if (out instanceof Promise) return out.then(redactResult, (e: unknown) => Promise.reject(redactError(e)))
        return redactResult(out)
      }
    },
  })
}

export class KanonClientService {
  private connecting?: Promise<KanonV2Client>

  public constructor(public readonly config: KanonModuleConfig) {}

  public get vdr(): string {
    return this.config.vdr
  }

  public async client(): Promise<KanonV2Client> {
    if (this.connecting === undefined) {
      this.connecting = KanonV2Client.connect({
        chainId: this.config.chainId,
        rpcUrls: this.config.rpcUrls,
        allowInsecureRpc: this.config.allowInsecureRpc,
        resolverRegistryAddress: this.config.resolverRegistryAddress,
        vdr: this.config.vdr,
        signer: this.config.privateKey === undefined ? undefined : new Wallet(this.config.privateKey),
        orgUuid: this.config.orgUuid,
      }).then(redacting, (e: unknown) => Promise.reject(redactError(e)))
      // A failed connect is not cached, so the next call retries.
      this.connecting.catch(() => {
        this.connecting = undefined
      })
    }
    return this.connecting
  }

  public async writer(): Promise<KanonV2Client> {
    if (this.config.readOnly) {
      throw new KanonV2Error('noSigner', 'the kanon module is in read-only mode, set privateKey to write')
    }
    return this.client()
  }

  public async destroy(): Promise<void> {
    const pending = this.connecting
    this.connecting = undefined
    if (pending !== undefined) (await pending.catch(() => undefined))?.destroy()
  }
}

// Credo 0.5 has no isRootAgentContext. The root agent context always uses this id (Agent.ts in @credo-ts/core).
const ROOT_CONTEXT_ID = 'default'

/** The writer for `agentContext`, refused outside the root context because one `privateKey` is one org and one DID. */
export async function rootWriter(agentContext: AgentContext): Promise<KanonV2Client> {
  if (agentContext.contextCorrelationId !== ROOT_CONTEXT_ID) {
    throw new KanonV2Error('notRootContext', 'only the root agent context can write to did:kanon, one privateKey is one org')
  }
  return agentContext.dependencyManager.resolve(KanonClientService).writer()
}

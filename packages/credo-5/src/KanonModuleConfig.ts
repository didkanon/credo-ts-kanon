import type { KanonPoseidon, KanonProver } from '@ajna-inc/kanon-sdk/v2'

import { SnarkjsKanonProver, isUuidV4, isValidVdrName } from '@ajna-inc/kanon-sdk/v2'
import { isAddress } from 'ethers'

const ARTIFACT_URL_RE = /^(https:\/\/\S+|http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/\S*)?)$/
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])

export type KanonAuthorizationCheckMode = 'reject' | 'warn'

export const DEFAULT_REVOCATION_SYNC_INTERVAL_MS = 10 * 60 * 1000

/**
 * Checks a Groth16 proof against the pinned vkey (`vkey.json` text). `proof` is in Solidity calldata order, as
 * `KanonProof.proof`. With snarkjs: `groth16.verify(JSON.parse(vkey), [...publicSignals], toSnarkjsProof(proof))`.
 */
export type KanonProofVerifier = (args: { vkey: string; publicSignals: readonly string[]; proof: readonly string[] }) => Promise<boolean>

/** Holder side of KNR-2 (REVOCATION.md section 6). Verifiers need none of it. */
export interface KanonRevocationOptions {
  /** Proves non-revocation. Takes precedence over `artifactBaseUrl`. Any prover other than `SnarkjsKanonProver` needs `proofVerifier`. */
  prover?: KanonProver
  /** Checks every proof of a custom `prover` against the pinned vkey before it leaves the wallet. */
  proofVerifier?: KanonProofVerifier
  /** Base url of the pinned circuit's zkey and wasm. Their hashes come from the sdk, not from this host. */
  artifactBaseUrl?: string
  /** Background registry sync. 0 turns the timer off. */
  syncIntervalMs?: number
  /**
   * Poseidon for holders and verifiers, or a loader for it, checked against the Kanon vectors before first use. The
   * default is circomlibjs, which needs WebAssembly, so React Native (Hermes) must set it, e.g. `kanonPoseidonFrom(hash)`.
   */
  poseidon?: KanonPoseidon | (() => Promise<KanonPoseidon>)
}

export interface KanonModuleConfigOptions {
  chainId: number | bigint
  /** https, or http to localhost only, unless `allowInsecureRpc`. The RPC is the trust root for VER-001 and VER-002. */
  rpcUrls: string[]
  /** Allows plain http to a non-loopback host, for a private network such as an in-cluster node. */
  allowInsecureRpc?: boolean
  resolverRegistryAddress: string
  vdr: string
  /** Omit for read-only mode. */
  privateKey?: string
  /** Org the key writes for. Defaults to the org the key is a member of in `vdr`. */
  orgUuid?: string
  /** VER-001 and VER-002 failure handling. `warn` only logs and is meant for tests. */
  authorizationCheck?: KanonAuthorizationCheckMode
  revocation?: KanonRevocationOptions
}

// v1 and address book settings. CLIENT-SPEC: clients only start from the resolver registry.
const REMOVED_OPTIONS = [
  'rpcUrl',
  'addressBook',
  'deployment',
  'deploymentPath',
  'issuerOrgId',
  'anonCredsStatusRegistryAddress',
  'registries',
  'networks',
] as const

const PRIVATE_KEY_RE = /^0x[0-9a-fA-F]{64}$/

function isAllowedRpcUrl(url: string, allowInsecure: boolean): boolean {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return false
  }
  if (parsed.protocol === 'https:') return true
  return parsed.protocol === 'http:' && (allowInsecure || LOOPBACK_HOSTS.has(parsed.hostname))
}

export class KanonModuleConfig {
  private readonly options: Readonly<KanonModuleConfigOptions>

  public constructor(options: KanonModuleConfigOptions) {
    KanonModuleConfig.validate(options)
    this.options = { ...options, rpcUrls: [...options.rpcUrls] }
  }

  private static validate(options: KanonModuleConfigOptions): void {
    const given = options as unknown as Record<string, unknown>
    for (const key of REMOVED_OPTIONS) {
      if (given[key] !== undefined) {
        throw new Error(`KanonModuleConfig: '${key}' is not supported in v2. Configure chainId, rpcUrls, resolverRegistryAddress and vdr`)
      }
    }
    const { chainId } = options
    const validChainId = typeof chainId === 'bigint' ? chainId > 0n : Number.isSafeInteger(chainId) && chainId > 0
    if (!validChainId) throw new Error(`KanonModuleConfig: invalid chainId ${String(chainId)}`)
    if (!Array.isArray(options.rpcUrls) || options.rpcUrls.length === 0 || options.rpcUrls.some((u) => typeof u !== 'string' || u.length === 0)) {
      throw new Error('KanonModuleConfig: rpcUrls must be a non-empty list of urls')
    }
    if (options.allowInsecureRpc !== undefined && typeof options.allowInsecureRpc !== 'boolean') {
      throw new Error('KanonModuleConfig: allowInsecureRpc must be a boolean')
    }
    options.rpcUrls.forEach((u, i) => {
      if (!isAllowedRpcUrl(u, options.allowInsecureRpc === true)) {
        // The url is left out of the message because hosted RPC urls often carry an API key.
        throw new Error(`KanonModuleConfig: rpcUrls[${i}] must be an https url (http only for localhost, or set allowInsecureRpc)`)
      }
    })
    if (typeof options.resolverRegistryAddress !== 'string' || !isAddress(options.resolverRegistryAddress)) {
      throw new Error(`KanonModuleConfig: invalid resolverRegistryAddress ${String(options.resolverRegistryAddress)}`)
    }
    if (typeof options.vdr !== 'string' || !isValidVdrName(options.vdr)) {
      throw new Error(`KanonModuleConfig: invalid vdr name ${String(options.vdr)}`)
    }
    if (options.privateKey !== undefined && !PRIVATE_KEY_RE.test(options.privateKey)) {
      throw new Error('KanonModuleConfig: privateKey must be 0x followed by 64 hex characters')
    }
    if (options.orgUuid !== undefined && !isUuidV4(options.orgUuid)) {
      throw new Error(`KanonModuleConfig: orgUuid must be a lowercase v4 uuid, got ${options.orgUuid}`)
    }
    if (options.authorizationCheck !== undefined && options.authorizationCheck !== 'reject' && options.authorizationCheck !== 'warn') {
      throw new Error(`KanonModuleConfig: authorizationCheck must be 'reject' or 'warn'`)
    }
    KanonModuleConfig.validateRevocation(options.revocation)
  }

  private static validateRevocation(revocation: KanonRevocationOptions | undefined): void {
    if (revocation === undefined) return
    if (revocation.prover !== undefined && typeof revocation.prover.prove !== 'function') {
      throw new Error('KanonModuleConfig: revocation.prover must implement prove(input)')
    }
    if (revocation.proofVerifier !== undefined && typeof revocation.proofVerifier !== 'function') {
      throw new Error('KanonModuleConfig: revocation.proofVerifier must be a function')
    }
    if (revocation.prover !== undefined && !(revocation.prover instanceof SnarkjsKanonProver) && revocation.proofVerifier === undefined) {
      // A SnarkjsKanonProver from the sdk's other build (ESM or CommonJS) is another class, and so a custom prover here.
      const otherCopy =
        revocation.prover.constructor?.name === 'SnarkjsKanonProver' ? '. This SnarkjsKanonProver comes from another copy of the sdk, import it from @ajna-inc/kanon' : ''
      throw new Error(`KanonModuleConfig: a custom revocation.prover needs revocation.proofVerifier, so its proofs are checked against the pinned vkey${otherCopy}`)
    }
    const poseidon = revocation.poseidon as unknown
    if (poseidon !== undefined && typeof poseidon !== 'function' && typeof (poseidon as { hash?: unknown } | null)?.hash !== 'function') {
      throw new Error('KanonModuleConfig: revocation.poseidon must be a KanonPoseidon (see kanonPoseidonFrom) or a function that loads one')
    }
    if (revocation.artifactBaseUrl !== undefined && !ARTIFACT_URL_RE.test(revocation.artifactBaseUrl)) {
      throw new Error(`KanonModuleConfig: revocation.artifactBaseUrl must be an https url (http only for localhost), got ${String(revocation.artifactBaseUrl)}`)
    }
    const interval = revocation.syncIntervalMs
    if (interval !== undefined && !(Number.isSafeInteger(interval) && interval >= 0)) {
      throw new Error(`KanonModuleConfig: revocation.syncIntervalMs must be a non-negative integer, got ${String(interval)}`)
    }
  }

  public get chainId(): bigint {
    return BigInt(this.options.chainId)
  }

  public get rpcUrls(): string[] {
    return [...this.options.rpcUrls]
  }

  public get allowInsecureRpc(): boolean {
    return this.options.allowInsecureRpc === true
  }

  public get resolverRegistryAddress(): string {
    return this.options.resolverRegistryAddress
  }

  public get vdr(): string {
    return this.options.vdr
  }

  public get privateKey(): string | undefined {
    return this.options.privateKey
  }

  public get orgUuid(): string | undefined {
    return this.options.orgUuid
  }

  public get readOnly(): boolean {
    return this.options.privateKey === undefined
  }

  public get authorizationCheck(): KanonAuthorizationCheckMode {
    return this.options.authorizationCheck ?? 'reject'
  }

  public get prover(): KanonProver | undefined {
    return this.options.revocation?.prover
  }

  public get proofVerifier(): KanonProofVerifier | undefined {
    return this.options.revocation?.proofVerifier
  }

  public get artifactBaseUrl(): string | undefined {
    return this.options.revocation?.artifactBaseUrl?.replace(/\/+$/, '')
  }

  public get poseidon(): KanonPoseidon | (() => Promise<KanonPoseidon>) | undefined {
    return this.options.revocation?.poseidon
  }

  public get revocationSyncIntervalMs(): number {
    return this.options.revocation?.syncIntervalMs ?? DEFAULT_REVOCATION_SYNC_INTERVAL_MS
  }
}

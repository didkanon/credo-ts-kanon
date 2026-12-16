import type { AgentContext } from '@credo-ts/core'
import type { KanonV2Client } from '@ajna-inc/kanon-sdk/v2'

import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

import { KanonModuleConfig, type KanonModuleConfigOptions } from '../src/KanonModuleConfig'
import { KanonClientService } from '../src/ledger'

export const VDR = 'wyedu'
export const ORG = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
export const DID = `did:kanon:${VDR}:org:${ORG}`
export const SCHEMA_ID = `${DID}/anoncreds/v0/SCHEMA/9b2f6c1e-8d4a-4f0b-a1c2-3d4e5f60718a`
export const CRED_DEF_ID = `${DID}/anoncreds/v0/CLAIM_DEF/1c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d`
export const REV_REG_ID = `${DID}/anoncreds/v0/REV_REG_DEF/7a8b9c0d-1e2f-4a3b-9c4d-5e6f7a8b9c0d`

export const BASE_OPTIONS: KanonModuleConfigOptions = {
  chainId: 31337,
  rpcUrls: ['http://127.0.0.1:1'],
  resolverRegistryAddress: '0x8A791620dd6260079BF849Dc5567aDC3F2FdC318',
  vdr: VDR,
}

export interface FakeLogger {
  warn: ReturnType<typeof vi.fn>
  debug: ReturnType<typeof vi.fn>
  error: ReturnType<typeof vi.fn>
  info: ReturnType<typeof vi.fn>
}

export interface FakeContext {
  agentContext: AgentContext
  service: KanonClientService
  logger: FakeLogger
  registered: Map<unknown, unknown>
}

export function fakeContext(client: Partial<KanonV2Client>, options: Partial<KanonModuleConfigOptions> = {}): FakeContext {
  const service = new KanonClientService(new KanonModuleConfig({ ...BASE_OPTIONS, privateKey: `0x${'11'.repeat(32)}`, ...options }))
  vi.spyOn(service, 'client').mockResolvedValue({ vdr: VDR, ...client } as KanonV2Client)
  const logger: FakeLogger = { warn: vi.fn(), debug: vi.fn(), error: vi.fn(), info: vi.fn() }
  const registered = new Map<unknown, unknown>([[KanonClientService, service]])
  const agentContext = {
    contextCorrelationId: 'default',
    isRootAgentContext: true,
    config: { logger },
    dependencyManager: {
      resolve: (token: unknown): unknown => {
        if (!registered.has(token)) throw new Error(`not registered: ${String(token)}`)
        return registered.get(token)
      },
      isRegistered: (token: unknown): boolean => registered.has(token),
    },
  } as unknown as AgentContext
  return { agentContext, service, logger, registered }
}

export function asTenant(agentContext: AgentContext): AgentContext {
  return { ...agentContext, contextCorrelationId: 'tenant-1', isRootAgentContext: false } as unknown as AgentContext
}

// Tests run from the package directory, so these work under both vitest (ESM) and jest (CommonJS).
export const KANON_ROOT = join(process.cwd(), '../../..')
export const CIRCUIT_BUILD_DIR = join(KANON_ROOT, 'contracts/build/circom/v2/')
export const HAVE_CIRCUIT_ARTIFACTS = existsSync(join(CIRCUIT_BUILD_DIR, 'manifest.json'))

export function revocationVectors(): any {
  return JSON.parse(readFileSync(join(KANON_ROOT, 'sdk/test/vectors/revocation-v2.json'), 'utf8'))
}

export interface SnarkjsGroth16 {
  verify(vkey: unknown, publicSignals: string[], proof: unknown): Promise<boolean>
}

/** snarkjs is an sdk dependency, not one of this package, so it is loaded from the sdk's own install. */
export function snarkjsGroth16(): SnarkjsGroth16 {
  const sdk = realpathSync(join(process.cwd(), 'node_modules/@ajna-inc/kanon-sdk'))
  return (createRequire(join(sdk, 'package.json'))('snarkjs') as { groth16: SnarkjsGroth16 }).groth16
}

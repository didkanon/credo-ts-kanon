import type { AgentContext, DependencyManager } from '@credo-ts/core'

import { realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

import { KANON_PINNED_CIRCUITS } from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsHolderServiceSymbol, AnonCredsVerifierServiceSymbol } from '@credo-ts/anoncreds'
import { EventEmitter } from '@credo-ts/core'
import { DidCommMessageHandlerRegistry } from '@credo-ts/didcomm'

import { KanonApi } from '../src/KanonApi'
import { KanonModule } from '../src/KanonModule'
import { SnarkjsKanonProver } from '../src'
import { abandonRefusedProofExchange } from '../src/anoncreds/formats/KanonAnonCredsProofFormatService'
import { DEFAULT_REVOCATION_SYNC_INTERVAL_MS, KanonModuleConfig, type KanonModuleConfigOptions } from '../src/KanonModuleConfig'
import { KanonClientService } from '../src/ledger'
import { KanonRevocationSyncService } from '../src/revocation/KanonRevocationSyncService'

import { BASE_OPTIONS } from './helpers'

function config(extra: Record<string, unknown> = {}): KanonModuleConfig {
  return new KanonModuleConfig({ ...BASE_OPTIONS, ...extra } as KanonModuleConfigOptions)
}

describe('KanonModuleConfig', () => {
  it('takes the CLIENT-SPEC shape', () => {
    const c = config({ rpcUrls: ['https://a.example', 'https://b.example'], privateKey: `0x${'ab'.repeat(32)}` })
    expect(c.chainId).toBe(31337n)
    expect(c.rpcUrls).toEqual(['https://a.example', 'https://b.example'])
    expect(c.resolverRegistryAddress).toBe(BASE_OPTIONS.resolverRegistryAddress)
    expect(c.vdr).toBe('wyedu')
    expect(c.readOnly).toBe(false)
    expect(c.authorizationCheck).toBe('reject')
  })

  it('is read-only without a key', () => {
    const c = config()
    expect(c.readOnly).toBe(true)
    expect(c.privateKey).toBeUndefined()
  })

  it('accepts a bigint chain id and the warn mode', () => {
    const c = config({ chainId: 1947n, authorizationCheck: 'warn' })
    expect(c.chainId).toBe(1947n)
    expect(c.authorizationCheck).toBe('warn')
  })

  it.each([
    ['addressBook', '0x8A791620dd6260079BF849Dc5567aDC3F2FdC318'],
    ['deployment', { chainId: 1 }],
    ['deploymentPath', './deployments/1947.json'],
    ['registries', {}],
    ['rpcUrl', 'http://a'],
    ['issuerOrgId', `0x${'00'.repeat(32)}`],
    ['anonCredsStatusRegistryAddress', '0x8A791620dd6260079BF849Dc5567aDC3F2FdC318'],
  ])('refuses the removed option %s', (key, value) => {
    expect(() => config({ [key]: value })).toThrow(new RegExp(`'${key}' is not supported`))
  })

  it.each([
    [{ chainId: 0 }, /chainId/],
    [{ chainId: 1.5 }, /chainId/],
    [{ rpcUrls: [] }, /rpcUrls/],
    [{ rpcUrls: [''] }, /rpcUrls/],
    [{ resolverRegistryAddress: '0x1234' }, /resolverRegistryAddress/],
    [{ vdr: 'org' }, /vdr/],
    [{ vdr: 'Wyedu' }, /vdr/],
    [{ privateKey: '0x1234' }, /privateKey/],
    [{ orgUuid: '3F2504E0-4F89-41D3-9A0C-0305E82C3301' }, /orgUuid/],
    [{ orgUuid: '3f2504e0-4f89-11d3-9a0c-0305e82c3301' }, /orgUuid/],
    [{ authorizationCheck: 'off' }, /authorizationCheck/],
    [{ revocation: { prover: {} } }, /revocation.prover/],
    [{ revocation: { prover: { prove: async () => ({ proof: [], publicSignals: [] }) } } }, /needs revocation.proofVerifier/],
    [{ revocation: { proofVerifier: 'yes' } }, /proofVerifier must be a function/],
    [{ revocation: { artifactBaseUrl: 'file:///tmp/zkey' } }, /artifactBaseUrl/],
    [{ revocation: { artifactBaseUrl: 'http://artifacts.example/kanon' } }, /https/],
    [{ revocation: { artifactBaseUrl: 'http://localhost.example/kanon' } }, /https/],
    [{ revocation: { syncIntervalMs: -1 } }, /syncIntervalMs/],
  ])('rejects %o', (extra, message) => {
    expect(() => config(extra)).toThrow(message)
  })
})

describe('KanonModuleConfig.rpcUrls (F54)', () => {
  it.each([
    [['http://rpc.kanon.example:8545']],
    [['https://a.example', 'http://10.0.0.5:8545']],
    [['ws://127.0.0.1:8545']],
    [['http://localhost.example:8545']],
    [['not a url']],
  ])('refuses %o, the RPC being the VER-001 and VER-002 trust root', (rpcUrls) => {
    expect(() => config({ rpcUrls })).toThrow(/rpcUrls\[\d\] must be an https url/)
  })

  it('accepts https anywhere and plain http to loopback only, and never echoes the url', () => {
    const urls = ['https://rpc.example/v3/key', 'http://localhost:8545', 'http://127.0.0.1:8545/x', 'http://[::1]:8545']
    expect(config({ rpcUrls: urls }).rpcUrls).toEqual(urls)
    expect(() => config({ rpcUrls: ['http://rpc.example/v3/SECRET-KEY'] })).toThrow(expect.objectContaining({ message: expect.not.stringContaining('SECRET-KEY') }))
  })

  it('takes plain http to another host with allowInsecureRpc', () => {
    expect(config({ rpcUrls: ['http://kanon-chain:8545'], allowInsecureRpc: true }).rpcUrls).toEqual(['http://kanon-chain:8545'])
    expect(() => config({ rpcUrls: ['ftp://kanon-chain:8545'], allowInsecureRpc: true })).toThrow(/rpcUrls\[0\]/)
    expect(() => config({ allowInsecureRpc: 'yes' })).toThrow(/allowInsecureRpc must be a boolean/)
  })
})

describe('KanonModuleConfig.revocation', () => {
  it('defaults to a 10 minute sync and no prover', () => {
    const c = config()
    expect(c.revocationSyncIntervalMs).toBe(DEFAULT_REVOCATION_SYNC_INTERVAL_MS)
    expect(DEFAULT_REVOCATION_SYNC_INTERVAL_MS).toBe(600_000)
    expect(c.prover).toBeUndefined()
    expect(c.artifactBaseUrl).toBeUndefined()
  })

  it('takes a prover, an artifact url without its trailing slash, and a sync interval', () => {
    const prover = { prove: vi.fn() }
    const proofVerifier = vi.fn()
    const c = config({ revocation: { prover, proofVerifier, artifactBaseUrl: 'https://a.example/kanon/', syncIntervalMs: 0 } })
    expect(c.prover).toBe(prover)
    expect(c.proofVerifier).toBe(proofVerifier)
    expect(c.artifactBaseUrl).toBe('https://a.example/kanon')
    expect(c.revocationSyncIntervalMs).toBe(0)
    expect(config({ revocation: { artifactBaseUrl: 'http://127.0.0.1:8080/kanon' } }).artifactBaseUrl).toBe('http://127.0.0.1:8080/kanon')
  })
})

describe('KanonModuleConfig.revocation.prover from @ajna-inc/kanon', () => {
  it('accepts the re-exported SnarkjsKanonProver with no proofVerifier', () => {
    const prover = new SnarkjsKanonProver({ circuit: KANON_PINNED_CIRCUITS[0], load: vi.fn() })
    expect(config({ revocation: { prover } }).prover).toBe(prover)
  })

  it('names the cause when the prover comes from the sdk CommonJS build', () => {
    const cjs = createRequire(join(realpathSync(join(process.cwd(), 'node_modules/@ajna-inc/kanon-sdk')), 'package.json'))('@ajna-inc/kanon-sdk/v2') as typeof import('@ajna-inc/kanon-sdk/v2')
    expect(cjs.SnarkjsKanonProver).not.toBe(SnarkjsKanonProver)
    const prover = new cjs.SnarkjsKanonProver({ circuit: cjs.KANON_PINNED_CIRCUITS[0], load: vi.fn() })
    expect(() => config({ revocation: { prover } })).toThrow(/needs revocation.proofVerifier.*another copy of the sdk, import it from @ajna-inc\/kanon/)
  })
})

describe('KanonClientService', () => {
  it('refuses writes in read-only mode without touching the network', async () => {
    const service = new KanonClientService(config())
    const connect = vi.spyOn(service, 'client')
    await expect(service.writer()).rejects.toMatchObject({ code: 'noSigner' })
    expect(connect).not.toHaveBeenCalled()
  })

  it('does not cache a failed connect', async () => {
    const service = new KanonClientService(config({ rpcUrls: ['http://127.0.0.1:1'] }))
    await expect(service.client()).rejects.toMatchObject({ code: 'rpcUnavailable' })
    await expect(service.client()).rejects.toMatchObject({ code: 'rpcUnavailable' })
  })
})

describe('KanonModule', () => {
  it('builds its config from the options', () => {
    const module = new KanonModule({ ...BASE_OPTIONS })
    expect(module.config).toBeInstanceOf(KanonModuleConfig)
    expect(module.config.readOnly).toBe(true)
    expect(module.api).toBe(KanonApi)
  })

  it.each([
    ['warn', 1],
    ['reject', 0],
  ] as const)("warns once at start when authorizationCheck is '%s' (F77)", async (mode, warnings) => {
    const module = new KanonModule({ ...BASE_OPTIONS, authorizationCheck: mode, revocation: { syncIntervalMs: 0 } })
    const registered = new Map<unknown, unknown>([
      [AnonCredsVerifierServiceSymbol, { verifyProof: vi.fn() }],
      [AnonCredsHolderServiceSymbol, {}],
      [EventEmitter, { on: vi.fn(), off: vi.fn() }],
    ])
    const dependencyManager = {
      registerInstance: (token: unknown, value: unknown): void => void registered.set(token, value),
      isRegistered: (token: unknown): boolean => registered.has(token),
      resolve: (token: unknown): unknown => registered.get(token),
    }
    const logger = { warn: vi.fn(), debug: vi.fn(), error: vi.fn(), info: vi.fn() }
    const agentContext = { config: { logger }, dependencyManager } as unknown as AgentContext
    module.register(dependencyManager as unknown as DependencyManager)
    await module.initialize(agentContext)
    ;(registered.get(KanonRevocationSyncService) as KanonRevocationSyncService).stop()
    expect((registered.get(EventEmitter) as { on: ReturnType<typeof vi.fn> }).on).toHaveBeenCalledTimes(1)
    const startWarnings = logger.warn.mock.calls.filter(([m]) => String(m).includes("authorizationCheck is 'warn'"))
    expect(startWarnings).toHaveLength(warnings)
    if (warnings > 0) expect(startWarnings[0][0]).toMatch(/VER-001 \(authorization\) and VER-002 \(revocation\)/)
  })

  it('registers the middleware that abandons a refused proof exchange once', async () => {
    const module = new KanonModule({ ...BASE_OPTIONS, revocation: { syncIntervalMs: 0 } })
    const handlers = new DidCommMessageHandlerRegistry()
    const registered = new Map<unknown, unknown>([
      [AnonCredsVerifierServiceSymbol, { verifyProof: vi.fn() }],
      [AnonCredsHolderServiceSymbol, {}],
      [EventEmitter, { on: vi.fn(), off: vi.fn() }],
      [DidCommMessageHandlerRegistry, handlers],
    ])
    const dependencyManager = {
      registerInstance: (token: unknown, value: unknown): void => void registered.set(token, value),
      isRegistered: (token: unknown): boolean => registered.has(token),
      resolve: (token: unknown): unknown => registered.get(token),
    }
    const logger = { warn: vi.fn(), debug: vi.fn(), error: vi.fn(), info: vi.fn() }
    const agentContext = { config: { logger }, dependencyManager } as unknown as AgentContext
    module.register(dependencyManager as unknown as DependencyManager)
    await module.initialize(agentContext)
    await module.initialize(agentContext)
    ;(registered.get(KanonRevocationSyncService) as KanonRevocationSyncService).stop()
    expect(handlers.messageHandlerMiddlewares).toEqual([abandonRefusedProofExchange])
  })
})

import type { AgentContext } from '@credo-ts/core'
import type { AddressInfo } from 'node:net'

import { KanonV2Client } from '@ajna-inc/kanon-sdk/v2'
import { createServer } from 'node:http'

import { KanonWrappedAnonCredsVerifierService } from '../src/anoncreds'
import { KanonDidResolver } from '../src/dids'
import { KanonModuleConfig } from '../src/KanonModuleConfig'
import { KanonClientService, redactUrls } from '../src/ledger'

import { BASE_OPTIONS, CRED_DEF_ID, DID, type FakeLogger } from './helpers'

const SECRETS = ['SECRET-PATH-KEY', 'SECRET-QUERY-KEY', 'SECRET-PW']

// Answers eth_chainId so connect succeeds, then 403 like a hosted RPC refusing a project key. Under /refuse/ every
// call is a 403, so connect fails too.
const server = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString()))
  req.on('end', () => {
    const { id, method } = JSON.parse(body) as { id: number; method: string }
    if (method === 'eth_chainId' && !(req.url ?? '').startsWith('/refuse/')) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: '0x7a69' }))
      return
    }
    res.writeHead(403, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'invalid project id' }))
  })
})
let port = 0

beforeAll(async () => {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  port = (server.address() as AddressInfo).port
})

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()))
})

function urls(prefix = ''): string[] {
  return [
    `http://127.0.0.1:${port}/${prefix}v3/SECRET-PATH-KEY`,
    `http://127.0.0.1:${port}/${prefix}rpc?apikey=SECRET-QUERY-KEY`,
    `http://user:SECRET-PW@127.0.0.1:${port}/${prefix}rpc`,
  ]
}

function context(rpcUrl: string): { agentContext: AgentContext; logger: FakeLogger; service: KanonClientService } {
  const service = new KanonClientService(new KanonModuleConfig({ ...BASE_OPTIONS, rpcUrls: [rpcUrl] }))
  const logger: FakeLogger = { warn: vi.fn(), debug: vi.fn(), error: vi.fn(), info: vi.fn() }
  const agentContext = {
    config: { logger },
    dependencyManager: { resolve: (token: unknown): unknown => (token === KanonClientService ? service : undefined) },
  } as unknown as AgentContext
  return { agentContext, logger, service }
}

function logged(logger: FakeLogger): string {
  return JSON.stringify([...logger.warn.mock.calls, ...logger.error.mock.calls])
}

function expectNoSecret(text: string): void {
  for (const secret of SECRETS) expect(text).not.toContain(secret)
}

describe('F79: rpc urls never reach logs or results', () => {
  it('redactUrls keeps scheme, host and port only', () => {
    expect(redactUrls('GET https://user:pw@rpc.example:8443/v3/key?x=1#f failed, "requestUrl": "http://h/p"')).toBe(
      'GET https://rpc.example:8443 failed, "requestUrl": "http://h"'
    )
  })

  it.each([0, 1, 2])('VER-001 failure text for rpc url %i names the host and drops the secret', async (i) => {
    const { agentContext, logger, service } = context(urls()[i])
    const verifier = new KanonWrappedAnonCredsVerifierService({ verifyProof: async () => true } as never, service)
    const ok = await verifier.verifyProof(agentContext, {
      credentialDefinitions: { [CRED_DEF_ID]: {} },
      proof: { identifiers: [{ cred_def_id: CRED_DEF_ID }] },
    } as never)
    expect(ok).toBe(false)
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/VER-001 failed/))
    expect(logged(logger)).toContain(`127.0.0.1:${port}`)
    expectNoSecret(logged(logger))
    await service.destroy()
  })

  it.each([0, 1, 2])('a failed connect and a failed resolve for rpc url %i drop the secret', async (i) => {
    const refused = context(urls('refuse/')[i])
    const connectError = (await refused.service.client().catch((e: unknown) => e)) as Error
    expect(connectError).toMatchObject({ code: 'rpcUnavailable' })
    expectNoSecret(`${connectError.message} ${connectError.stack}`)

    const { agentContext, logger, service } = context(urls()[i])
    const result = await new KanonDidResolver().resolve(agentContext, DID)
    expect(result.didDocument).toBeNull()
    expectNoSecret(JSON.stringify(result.didResolutionMetadata))
    expectNoSecret(logged(logger))
    const thrown = (await (await service.client()).getRevocationOf(CRED_DEF_ID).catch((e: unknown) => e)) as Error
    expect(thrown).toBeInstanceOf(Error)
    expectNoSecret(`${thrown.message} ${thrown.stack} ${JSON.stringify(thrown)}`)
    await service.destroy()
  })

  it('keeps the error class and code of what the client throws', async () => {
    const service = new KanonClientService(new KanonModuleConfig(BASE_OPTIONS))
    const error = Object.assign(new Error('failed https://rpc.example/v3/SECRET-PATH-KEY'), { code: 'X', info: { requestUrl: 'https://rpc.example/v3/SECRET-PATH-KEY' } })
    const connect = vi.spyOn(KanonV2Client, 'connect').mockResolvedValue({
      getRevocationOf: async () => {
        throw error
      },
      getCredDefAuthorization: async () => ({ error: 'internalError', message: 'from https://rpc.example/v3/SECRET-PATH-KEY' }),
    } as unknown as KanonV2Client)
    try {
      const client = await service.client()
      await expect(client.getRevocationOf(CRED_DEF_ID)).rejects.toBe(error)
      expect(error).toMatchObject({ code: 'X', message: 'failed https://rpc.example', info: { requestUrl: 'https://rpc.example' } })
      expect(await client.getCredDefAuthorization(CRED_DEF_ID)).toEqual({ error: 'internalError', message: 'from https://rpc.example' })
    } finally {
      connect.mockRestore()
    }
  })
})

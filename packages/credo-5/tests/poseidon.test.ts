import type { KanonPoseidon, KanonV2Client, RevocationChunk } from '@ajna-inc/kanon-sdk/v2'

import { CredentialDefinition, CredentialOffer, Schema } from '@hyperledger/anoncreds-shared'
import { anoncreds } from '@hyperledger/anoncreds-nodejs'
import { LIVE, credentialLeaf, kanonPoseidonFrom, loadKanonPoseidon, pathFromChunk, rootFromPath, zeroHashes } from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsLinkSecretRepository, AnonCredsModuleConfig } from '@credo-ts/anoncreds'
import { W3cCredentialRepository } from '@credo-ts/core'
import { GenericRecordsApi } from '@credo-ts/core/build/modules/generic-records'

import { KanonWrappedAnonCredsHolderService } from '../src/anoncreds'
import { KanonModuleConfig } from '../src/KanonModuleConfig'
import { KanonRevocationSyncService } from '../src/revocation'
import { kanonPoseidon } from '../src/revocation/poseidon'

import { BASE_OPTIONS, CRED_DEF_ID, DID, SCHEMA_ID, fakeContext } from './helpers'

jest.mock('@ajna-inc/kanon-sdk/v2', () => ({
  ...jest.requireActual<typeof import('@ajna-inc/kanon-sdk/v2')>('@ajna-inc/kanon-sdk/v2'),
  loadKanonPoseidon: jest.fn(async () => {
    throw new Error('WebAssembly is not defined')
  }),
}))

interface StoredRecord {
  id: string
  content: Record<string, unknown>
  tags: Record<string, string>
  setTags(tags: Record<string, string>): void
}

class MemoryGenericRecords {
  public readonly records = new Map<string, StoredRecord>()

  public async save({ content, tags }: { content: Record<string, unknown>; tags: Record<string, string> }): Promise<StoredRecord> {
    const record = this.record(`r${this.records.size}`, content, tags)
    this.records.set(record.id, record)
    return this.record(record.id, record.content, record.tags)
  }

  public async findById(id: string): Promise<StoredRecord | null> {
    const r = this.records.get(id)
    return r === undefined ? null : this.record(r.id, r.content, r.tags)
  }

  public async update(record: StoredRecord): Promise<void> {
    this.records.set(record.id, this.record(record.id, record.content, record.tags))
  }

  public async findAllByQuery(query: Record<string, string>): Promise<StoredRecord[]> {
    return [...this.records.values()]
      .filter((r) => Object.entries(query).every(([k, v]) => r.tags[k] === v))
      .map((r) => this.record(r.id, r.content, r.tags))
  }

  private record(id: string, content: Record<string, unknown>, tags: Record<string, string>): StoredRecord {
    const r: StoredRecord = {
      id,
      content: structuredClone(content),
      tags: { ...tags },
      setTags: (t) => {
        r.tags = { ...t }
      },
    }
    return r
  }
}

async function realPoseidon(): Promise<KanonPoseidon> {
  return jest.requireActual<typeof import('@ajna-inc/kanon-sdk/v2')>('@ajna-inc/kanon-sdk/v2').loadKanonPoseidon()
}

describe('revocation.poseidon', () => {
  it('is a KanonPoseidon or a loader', () => {
    expect(() => new KanonModuleConfig({ ...BASE_OPTIONS, revocation: { poseidon: { hash: 1 } as never } })).toThrow('revocation.poseidon must be')
    expect(() => new KanonModuleConfig({ ...BASE_OPTIONS, revocation: { poseidon: kanonPoseidonFrom(() => 0n) } })).not.toThrow()
    expect(() => new KanonModuleConfig({ ...BASE_OPTIONS, revocation: { poseidon: async () => kanonPoseidonFrom(() => 0n) } })).not.toThrow()
  })

  it('without it the sdk circomlibjs Poseidon is used, which fails where WebAssembly is missing', async () => {
    await expect(kanonPoseidon(new KanonModuleConfig(BASE_OPTIONS))).rejects.toThrow('WebAssembly is not defined')
    expect(loadKanonPoseidon).toHaveBeenCalled()
  })

  it('refuses a Poseidon that does not match the Kanon vectors, and loads a good one once', async () => {
    const wrong = kanonPoseidonFrom((inputs) => inputs.reduce((a, b) => a + b, 0n))
    await expect(kanonPoseidon(new KanonModuleConfig({ ...BASE_OPTIONS, revocation: { poseidon: wrong } }))).rejects.toMatchObject({
      code: 'poseidonMismatch',
    })
    const real = await realPoseidon()
    const loader = vi.fn(async () => real)
    const config = new KanonModuleConfig({ ...BASE_OPTIONS, revocation: { poseidon: loader } })
    expect(await kanonPoseidon(config)).toBe(real)
    expect(await kanonPoseidon(config)).toBe(real)
    expect(loader).toHaveBeenCalledTimes(1)
  })
})

describe('a holder with an injected Poseidon and no WebAssembly', () => {
  const global = globalThis as { WebAssembly?: unknown }
  const webAssembly = global.WebAssembly
  let poseidon: KanonPoseidon

  beforeAll(async () => {
    expect(anoncreds).toBeDefined()
    poseidon = await realPoseidon()
    global.WebAssembly = undefined
  })

  afterAll(() => {
    global.WebAssembly = webAssembly
  })

  it('requests, stores and activates a KNR-2 credential', async () => {
    const schema = Schema.create({ name: 'diploma', version: '1.0', issuerId: DID, attributeNames: ['name'] })
    const { credentialDefinition, credentialDefinitionPrivate, keyCorrectnessProof } = CredentialDefinition.create({
      schemaId: SCHEMA_ID,
      schema,
      issuerId: DID,
      tag: 'kanon',
      signatureType: 'CL',
      supportRevocation: false,
    })
    const offer = CredentialOffer.create({ schemaId: SCHEMA_ID, credentialDefinitionId: CRED_DEF_ID, keyCorrectnessProof })

    jest.mocked(loadKanonPoseidon).mockClear()
    let chunk: RevocationChunk | undefined
    const client = {
      getCredentialDefinition: vi.fn(async () => ({ credentialDefinitionMetadata: { kanon: { revocation: { circuit: 1 } } } })),
      getLatestBlock: vi.fn(async () => ({ number: 12_000, timestamp: Math.floor(Date.now() / 1000) })),
      findLeafInserted: vi.fn(async () => [{ index: 0, leaf: chunk?.leaves[0], blockNumber: 11_990, txHash: '0x' }]),
      getRevocationChunk: vi.fn(async () => chunk),
      getRevocationRegistryState: vi.fn(async () => ({ exists: true, circuit: 1, nextIndex: 1, revokedCount: 0, revEpoch: 0, revEpochStartedAt: 0, createdAt: 0, root: chunk?.root })),
    }
    const ctx = fakeContext(client as unknown as Partial<KanonV2Client>, { revocation: { poseidon } })
    const store = new MemoryGenericRecords()
    ctx.registered.set(GenericRecordsApi, store)
    ctx.registered.set(AnonCredsLinkSecretRepository, { getByLinkSecretId: async () => ({ linkSecretId: 'ls', value: '123456789' }) })
    ctx.registered.set(AnonCredsModuleConfig, { autoCreateLinkSecret: false })
    ctx.registered.set(W3cCredentialRepository, { findById: async () => null })
    const sync = new KanonRevocationSyncService(ctx.service)
    const inner = { storeCredential: vi.fn(async () => 'cred-1') }
    const holder = new KanonWrappedAnonCredsHolderService(inner as never, ctx.service, sync, {} as never)

    const { credentialRequest, credentialRequestMetadata } = await holder.createCredentialRequest(ctx.agentContext, {
      credentialOffer: offer.toJson() as never,
      credentialDefinition: credentialDefinition.toJson() as never,
      linkSecretId: 'ls',
    })
    expect(credentialRequest.entropy).toMatch(/^kanon:hc1:[0-9a-f]{64}$/)

    await holder.storeCredential(ctx.agentContext, {
      credential: { values: { name: { raw: 'Alice', encoded: '11' } } } as never,
      credentialRequestMetadata,
      credentialDefinition: credentialDefinition.toJson() as never,
      schema: { issuerId: DID, name: 'diploma', version: '1.0', attrNames: ['name'] },
      credentialDefinitionId: CRED_DEF_ID,
    })
    const [record] = store.records.values()
    const leaf = credentialLeaf(poseidon, { credDefId: CRED_DEF_ID, attrNames: ['name'], encodedValues: { name: '11' }, commitment: BigInt(record.content.commitment as string) })
    expect(record.content).toMatchObject({ state: 'activating', leaf: leaf.toString() })

    const leaves = [leaf, ...new Array<bigint>(255).fill(0n)]
    const times = [2_000_000_000n + (LIVE << 64n), ...new Array<bigint>(255).fill(0n)]
    chunk = { chunkIndex: 0, leaves, times, upperSiblings: zeroHashes(poseidon).slice(8, 24), root: 0n, revEpoch: 0, nextIndex: 1 }
    chunk.root = rootFromPath(poseidon, 0, poseidon.entry(leaf, times[0]), pathFromChunk(poseidon, 0, chunk))
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toEqual({
      credentialId: 'cred-1',
      credDefId: CRED_DEF_ID,
      state: 'active',
      leafIndex: 0,
      syncedBlock: 12_000,
      issuedAt: 2_000_000_000,
    })
    expect(loadKanonPoseidon).not.toHaveBeenCalled()

    for (const h of [schema, credentialDefinition, credentialDefinitionPrivate, keyCorrectnessProof, offer]) h.handle.clear()
  })
})

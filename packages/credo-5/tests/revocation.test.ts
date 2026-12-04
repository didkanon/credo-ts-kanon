import type { AnonCredsProofRequest } from '@credo-ts/anoncreds'
import type { ProofExchangeRecord } from '@credo-ts/core'
import type { KanonCircuitInput, KanonPoseidon, KanonProver, KanonV2Client, RevocationChunk } from '@ajna-inc/kanon-sdk/v2'

import {
  CHUNK_SIZE,
  KANON_PINNED_CIRCUITS,
  KanonRevocationError,
  SnarkjsKanonProver,
  createNonRevocationPresentation,
  credDefFeltOf,
  decodeNonRevocationWire,
  loadKanonPoseidon,
  nodeFileLoader,
  parseObjectId as parseKanonObjectId,
  pathFromChunk,
  publicSignalsOf,
  rootFromPath,
  subProofStatement,
  zeroHashes,
} from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsHolderServiceSymbol, AnonCredsLinkSecretRepository, AnonCredsProofFormatService } from '@credo-ts/anoncreds'
import { Attachment, AttachmentData, JsonEncoder } from '@credo-ts/core'
import { sha256 } from 'ethers'
import { GenericRecordsApi } from '@credo-ts/core/build/modules/generic-records'

import { KanonAnonCredsProofFormatService, KanonWrappedAnonCredsHolderService } from '../src/anoncreds'
import { KanonApi } from '../src/KanonApi'
import { KanonModuleConfig, type KanonModuleConfigOptions } from '../src/KanonModuleConfig'
import {
  ACTIVATION_TIMEOUT_MS,
  KANON_REVOCATION_RECORD_VERSION,
  KanonProverProvider,
  KanonRevocationSyncService,
  MAX_ARTIFACT_BYTES,
  type KanonFetch,
  type KanonRevocationRecordContent,
  PENDING_NONREV_VALUE,
  hasNonRevReferent,
  prepareKanonProofRequest,
  toSnarkjsProof,
  withoutNonRevReferent,
} from '../src/revocation'
import { saveRevocationRecord } from '../src/revocation/records'

import { BASE_OPTIONS, CIRCUIT_BUILD_DIR, CRED_DEF_ID, HAVE_CIRCUIT_ARTIFACTS, fakeContext, revocationVectors, snarkjsGroth16 } from './helpers'

describe('prepareKanonProofRequest', () => {
  const request = { name: 'p', version: '1', nonce: '1', requested_attributes: { name: { name: 'name' } }, requested_predicates: {} }

  it('adds kanon_nonrev with no restrictions and keeps the rest', () => {
    const prepared = prepareKanonProofRequest(request)
    expect(prepared.requested_attributes).toEqual({ name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } })
    expect(request.requested_attributes).toEqual({ name: { name: 'name' } })
    expect(prepareKanonProofRequest(prepared)).toEqual(prepared)
  })

  it.each([
    ['restrictions on kanon_nonrev', { kanon_nonrev: { name: 'kanon_nonrev', restrictions: [{ cred_def_id: CRED_DEF_ID }] } }],
    ['kanon_nonrev under another referent', { leak: { name: 'kanon_nonrev' } }],
    ['kanon_nonrev in a names group', { group: { names: ['name', 'kanon_nonrev'] } }],
    ['a different attribute under the kanon_nonrev referent', { kanon_nonrev: { name: 'name' } }],
  ])('refuses %s', (_name, requested) => {
    expect(() => hasNonRevReferent(requested)).toThrow(/kanon_nonrev must be requested only/)
    expect(() => prepareKanonProofRequest({ requested_attributes: requested })).toThrow(KanonRevocationError)
  })

  it('strips only the kanon_nonrev referent', () => {
    expect(withoutNonRevReferent({ name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } })).toEqual({ name: { name: 'name' } })
  })
})

function attachment(data: unknown): Attachment {
  return new Attachment({ id: 'a', mimeType: 'application/json', data: new AttachmentData({ base64: JsonEncoder.toBase64(data) }) })
}

describe('KanonAnonCredsProofFormatService', () => {
  const proofRecord = {} as ProofExchangeRecord
  const credentialInfo = { credentialId: 'cred-1', attributes: { name: 'Alice' }, credentialDefinitionId: CRED_DEF_ID, schemaId: 's', methodName: 'kanon', linkSecretId: 'ls', revocationRegistryId: null, credentialRevocationId: null, createdAt: new Date(0), updatedAt: new Date(0) }
  const request: AnonCredsProofRequest = {
    name: 'p',
    version: '1',
    nonce: '42',
    requested_attributes: { name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } },
    requested_predicates: {},
  }

  function holderContext(matches: (typeof credentialInfo)[] = [credentialInfo]): { ctx: ReturnType<typeof fakeContext>; asked: string[] } {
    const asked: string[] = []
    const ctx = fakeContext({})
    ;(ctx.agentContext as unknown as { wallet: unknown }).wallet = { generateNonce: async () => '99' }
    ctx.registered.set(GenericRecordsApi, new MemoryGenericRecords())
    ctx.registered.set(AnonCredsHolderServiceSymbol, {
      getCredentialsForProofRequest: async (_c: unknown, o: { attributeReferent: string }) => {
        asked.push(o.attributeReferent)
        return o.attributeReferent === 'name' || o.attributeReferent === 'gpa' ? matches.map((m) => ({ credentialInfo: m })) : []
      },
    })
    return { ctx, asked }
  }

  function kanonCredential(credentialId: string, updatedAt: number): typeof credentialInfo {
    return { ...credentialInfo, credentialId, updatedAt: new Date(updatedAt) }
  }

  async function storeState(ctx: ReturnType<typeof fakeContext>, credentialId: string, state: KanonRevocationRecordContent['state']): Promise<void> {
    await saveRevocationRecord(ctx.agentContext, {
      version: KANON_REVOCATION_RECORD_VERSION,
      credDefId: CRED_DEF_ID,
      linkSecretId: 'ls',
      blind: '1',
      commitment: '2',
      requestNonce: credentialId,
      startBlock: 100,
      state,
      credentialId,
      leaf: '777',
    })
  }

  const withPredicate: AnonCredsProofRequest = {
    ...request,
    requested_predicates: { gpa: { name: 'gpa', p_type: '>=', p_value: 3 } },
  }

  it.each([
    ['revoked', 'live-old'],
    ['activating', 'live-old'],
    ['failed', 'live-old'],
    ['active', 'new'],
  ] as const)('auto-selection picks the older active credential over a newer %s one of the same cred def', async (newState, expected) => {
    const { ctx } = holderContext([kanonCredential('live-old', 1000), kanonCredential('new', 2000)])
    await storeState(ctx, 'live-old', 'active')
    await storeState(ctx, 'new', newState)
    const selected = await new KanonAnonCredsProofFormatService().selectCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(withPredicate),
    })
    expect(selected.attributes.name.credentialId).toBe(expected)
    expect(selected.predicates.gpa.credentialId).toBe(expected)
    expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: PENDING_NONREV_VALUE })
  })

  it('getCredentialsForRequest flags revoked KNR-2 credentials, drops them by default and lists live ones first', async () => {
    const { ctx } = holderContext([kanonCredential('plain', 500), kanonCredential('live-old', 1000), kanonCredential('revoked-new', 2000)])
    await storeState(ctx, 'live-old', 'active')
    await storeState(ctx, 'revoked-new', 'revoked')
    const service = new KanonAnonCredsProofFormatService()
    const all = await service.getCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(withPredicate),
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    expect(all.attributes.name.map((m) => [m.credentialId, m.revoked])).toEqual([
      ['live-old', false],
      ['plain', undefined],
      ['revoked-new', true],
    ])
    expect(all.predicates.gpa.map((m) => m.credentialId)).toEqual(['live-old', 'plain', 'revoked-new'])
    const live = await service.getCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(withPredicate) })
    expect(live.attributes.name.map((m) => m.credentialId)).toEqual(['live-old', 'plain'])
    expect(live.predicates.gpa.map((m) => m.credentialId)).toEqual(['live-old', 'plain'])
  })

  it('auto-selection refuses to send a revoked credential when every match is revoked', async () => {
    const { ctx } = holderContext([kanonCredential('revoked-old', 1000), kanonCredential('revoked-new', 2000)])
    await storeState(ctx, 'revoked-old', 'revoked')
    await storeState(ctx, 'revoked-new', 'revoked')
    const service = new KanonAnonCredsProofFormatService()
    await expect(service.selectCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request) })).rejects.toMatchObject({
      code: 'credential_revoked',
    })
    await expect(
      service.acceptRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request), attachmentId: 'presentation' })
    ).rejects.toMatchObject({ code: 'credential_revoked' })
    const anyway = await service.selectCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(request),
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    expect(anyway.attributes.name).toMatchObject({ credentialId: 'revoked-new', revoked: true })
  })

  it('createRequest adds the kanon_nonrev referent', async () => {
    const { ctx } = holderContext()
    const { attachment: a } = await new KanonAnonCredsProofFormatService().createRequest(ctx.agentContext, {
      proofRecord,
      proofFormats: { anoncreds: { name: 'p', version: '1', requested_attributes: { name: { name: 'name' } } } },
    })
    expect(a.getDataAsJson<AnonCredsProofRequest>().requested_attributes).toEqual({ name: { name: 'name' }, kanon_nonrev: { name: 'kanon_nonrev' } })
  })

  it('auto-selection: stock Credo throws on kanon_nonrev, the Kanon service selects and marks it pending', async () => {
    const { ctx, asked } = holderContext()
    await expect(
      new AnonCredsProofFormatService().selectCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request) })
    ).rejects.toThrow('Unable to automatically select requested attributes')

    asked.length = 0
    const selected = await new KanonAnonCredsProofFormatService().selectCredentialsForRequest(ctx.agentContext, {
      proofRecord,
      requestAttachment: attachment(request),
    })
    expect(asked).toEqual(['name'])
    expect(Object.keys(selected.attributes)).toEqual(['name'])
    expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: PENDING_NONREV_VALUE })
  })

  const proposal = { name: 'p', version: '1', nonce: '1', requested_attributes: { name: { name: 'name', restrictions: [{ cred_def_id: CRED_DEF_ID }] } }, requested_predicates: {} }

  it('F56: acceptProposal adds kanon_nonrev with a fresh nonce, so a proposal-started proof can pass VER-002', async () => {
    const { ctx } = holderContext()
    const service = new KanonAnonCredsProofFormatService()
    const accepted = await service.acceptProposal(ctx.agentContext, { proofRecord, proposalAttachment: attachment(proposal), attachmentId: 'req' })
    expect(accepted.attachment.id).toBe('req')
    const request = accepted.attachment.getDataAsJson<AnonCredsProofRequest>()
    expect(request.nonce).toBe('99')
    expect(request.requested_attributes).toEqual({ ...proposal.requested_attributes, kanon_nonrev: { name: 'kanon_nonrev' } })

    const selected = await service.selectCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: accepted.attachment })
    expect(selected.selfAttestedAttributes).toEqual({ kanon_nonrev: PENDING_NONREV_VALUE })

    const again = await service.acceptProposal(ctx.agentContext, { proofRecord, proposalAttachment: accepted.attachment, attachmentId: 'req' })
    expect(again.attachment.getDataAsJson<AnonCredsProofRequest>().requested_attributes).toEqual(request.requested_attributes)
    const leaky = { ...proposal, requested_attributes: { ...proposal.requested_attributes, other: { name: 'kanon_nonrev' } } }
    await expect(service.acceptProposal(ctx.agentContext, { proofRecord, proposalAttachment: attachment(leaky), attachmentId: 'req' })).rejects.toMatchObject({
      code: 'invalidRequest',
    })
  })

  it('F56: auto-respond compares proposal and request without the injected kanon_nonrev, and still sees a real difference', async () => {
    const { ctx } = holderContext()
    const service = new KanonAnonCredsProofFormatService()
    const request = { ...proposal, nonce: '99', requested_attributes: { ...proposal.requested_attributes, kanon_nonrev: { name: 'kanon_nonrev' } } }
    const both = { proofRecord, proposalAttachment: attachment(proposal), requestAttachment: attachment(request) }
    expect(await new AnonCredsProofFormatService().shouldAutoRespondToRequest(ctx.agentContext, both)).toBe(false)
    expect(await service.shouldAutoRespondToRequest(ctx.agentContext, both)).toBe(true)
    expect(await service.shouldAutoRespondToProposal(ctx.agentContext, both)).toBe(true)

    const widened = { ...request, requested_attributes: { ...request.requested_attributes, degree: { name: 'degree' } } }
    const differs = { proofRecord, proposalAttachment: attachment(proposal), requestAttachment: attachment(widened) }
    expect(await service.shouldAutoRespondToRequest(ctx.agentContext, differs)).toBe(false)
    expect(await service.shouldAutoRespondToProposal(ctx.agentContext, differs)).toBe(false)
  })

  it('hides kanon_nonrev from getCredentialsForRequest', async () => {
    const { ctx, asked } = holderContext()
    const found = await new KanonAnonCredsProofFormatService().getCredentialsForRequest(ctx.agentContext, { proofRecord, requestAttachment: attachment(request) })
    expect(Object.keys(found.attributes)).toEqual(['name'])
    expect(asked).toEqual(['name'])
  })
})

describe('KanonProverProvider', () => {
  const pinned = KANON_PINNED_CIRCUITS[0]
  const vkeyHash = pinned.vkeyHash

  function config(revocation: KanonModuleConfigOptions['revocation']): KanonModuleConfig {
    return new KanonModuleConfig({ ...BASE_OPTIONS, revocation })
  }

  function client(onChain = vkeyHash): { c: KanonV2Client; getRevocationVerifier: ReturnType<typeof vi.fn> } {
    const getRevocationVerifier = vi.fn().mockResolvedValue({ circuit: 1, address: '0x1', vkeyHash: onChain, isDev: true })
    return { c: { getRevocationVerifier } as unknown as KanonV2Client, getRevocationVerifier }
  }

  it('needs a prover or an artifact url', async () => {
    await expect(new KanonProverProvider(config(undefined)).proverFor(client().c, 'wyedu', 1)).rejects.toMatchObject({ code: 'noProver' })
  })

  it('checks a configured snarkjs prover against the pinned circuit for the on-chain VKEY_HASH', async () => {
    const prover = new SnarkjsKanonProver({ circuit: pinned, load: vi.fn() })
    const { c, getRevocationVerifier } = client()
    expect(await new KanonProverProvider(config({ prover })).proverFor(c, 'wyedu', 1)).toBe(prover)
    expect(getRevocationVerifier).toHaveBeenCalledWith(1, 'wyedu')
    await expect(new KanonProverProvider(config({ prover })).proverFor(client(`0x${'cd'.repeat(32)}`).c, 'wyedu', 1)).rejects.toMatchObject({
      code: 'artifactMismatch',
    })
    const unpinned = new SnarkjsKanonProver({ circuit: { ...pinned, zkeySha256: '00'.repeat(32) }, load: vi.fn() })
    await expect(new KanonProverProvider(config({ prover: unpinned })).proverFor(client().c, 'wyedu', 1)).rejects.toMatchObject({
      code: 'artifactMismatch',
    })
  })

  async function presentWith(prover: KanonProver): Promise<string> {
    const v = revocationVectors()
    const pr = v.presentation
    const st = subProofStatement(pr.proofRequest, pr.requestedProof, 0)
    const h = v.holders[pr.holderIndex]
    return (
      await createNonRevocationPresentation(prover, await loadKanonPoseidon(), {
        nonce: pr.nonce,
        tagSalt: BigInt(pr.tagSalt),
        credentials: [
          {
            credDefId: v.ids.credDefId,
            attrNames: v.slots.attrNames,
            encodedValues: Object.fromEntries(Object.entries(h.values as Record<string, { encoded: string }>).map(([k, x]) => [k, x.encoded])),
            secret: { lsLo: BigInt(h.lsLo), lsHi: BigInt(h.lsHi), blind: BigInt(h.blind) },
            leafIndex: pr.leafIndex,
            root: BigInt(v.tree.final.root),
            path: (v.tree.final.livePaths as { index: number; pathElements: string[] }[]).find((x) => x.index === pr.leafIndex)!.pathElements.map(BigInt),
            referents: st.referents,
            revealed: st.revealed.map((r) => r.name),
            predicates: st.predicates,
          },
        ],
      })
    ).encoded
  }

  it('F13: wraps a custom prover and refuses its proof when it does not verify against the pinned vkey', async () => {
    const seen: string[] = []
    const prove = vi.fn(async (input: KanonCircuitInput) => ({ proof: [String(input.lsLo), String(input.lsHi), String(input.blind), '0', '0', '0', '0', '0'], publicSignals: publicSignalsOf(input) }))
    const proofVerifier = vi.fn(async ({ vkey }: { vkey: string }) => {
      seen.push(vkey)
      return false
    })
    const { c, getRevocationVerifier } = client()
    const wrapped = await new KanonProverProvider(config({ prover: { prove }, proofVerifier })).proverFor(c, 'wyedu', 1)
    expect(wrapped).not.toBe(prove)
    expect(getRevocationVerifier).toHaveBeenCalledWith(1, 'wyedu')
    await expect(presentWith(wrapped)).rejects.toMatchObject({ code: 'proofInvalid' })
    expect(prove).toHaveBeenCalledTimes(1)
    expect(seen).toEqual([pinned.vkey])
  })

  it('F13: a prover that claims the pinned circuit but returns junk, or other public signals, is refused', async () => {
    const proofVerifier = vi.fn(async () => false)
    const claims = { circuit: pinned, prove: async (input: KanonCircuitInput) => ({ proof: new Array(8).fill('9'), publicSignals: publicSignalsOf(input) }) }
    await expect(presentWith(await new KanonProverProvider(config({ prover: claims, proofVerifier })).proverFor(client().c, 'wyedu', 1))).rejects.toMatchObject({
      code: 'proofInvalid',
    })
    const accepting = vi.fn(async () => true)
    const lies = { prove: async () => ({ proof: new Array(8).fill('9'), publicSignals: ['1'] }) }
    await expect(presentWith(await new KanonProverProvider(config({ prover: lies, proofVerifier: accepting })).proverFor(client().c, 'wyedu', 1))).rejects.toMatchObject({
      code: 'publicSignalMismatch',
    })
    expect(accepting).not.toHaveBeenCalled()
  })

  it('F13: a custom prover is refused for an on-chain VKEY_HASH the sdk does not pin, and needs a proof verifier', async () => {
    const prover = { prove: vi.fn() }
    await expect(
      new KanonProverProvider(config({ prover, proofVerifier: vi.fn() })).proverFor(client(`0x${'cd'.repeat(32)}`).c, 'wyedu', 1)
    ).rejects.toMatchObject({ code: 'artifactMismatch' })
    expect(prover.prove).not.toHaveBeenCalled()
  })

  ;(HAVE_CIRCUIT_ARTIFACTS ? it : it.skip)('F13: an honest custom prover with a real proof verifier still proves', async () => {
    const snarkjs = new SnarkjsKanonProver({
      circuit: pinned,
      load: nodeFileLoader({ wasm: CIRCUIT_BUILD_DIR + pinned.files.wasm, zkey: CIRCUIT_BUILD_DIR + pinned.files.zkey }),
    })
    const groth16 = snarkjsGroth16()
    const proofVerifier = vi.fn(async ({ vkey, publicSignals, proof }: { vkey: string; publicSignals: readonly string[]; proof: readonly string[] }) =>
      groth16.verify(JSON.parse(vkey), [...publicSignals], toSnarkjsProof(proof))
    )
    const custom = { prove: (input: KanonCircuitInput) => snarkjs.prove(input) }
    const wrapped = await new KanonProverProvider(config({ prover: custom, proofVerifier })).proverFor(client().c, 'wyedu', 1)
    const wire = decodeNonRevocationWire(await presentWith(wrapped))
    expect(wire.entries[0].proof).toHaveLength(8)
    expect(proofVerifier).toHaveBeenCalledTimes(1)
    await expect(proofVerifier.mock.results[0].value).resolves.toBe(true)
  })

  function fakeFetch(files: Record<string, unknown>): { fetchImpl: KanonFetch; urls: string[] } {
    const urls: string[] = []
    const fetchImpl: KanonFetch = async (url) => {
      urls.push(url)
      const body = files[url]
      return {
        ok: body !== undefined,
        status: body === undefined ? 404 : 200,
        arrayBuffer: async () => (body as Uint8Array).buffer as ArrayBuffer,
      }
    }
    return { fetchImpl, urls }
  }

  function streamingFetch(total: number, headers: Record<string, string> = {}): { fetchImpl: KanonFetch; read: () => number } {
    let read = 0
    const piece = new Uint8Array(1024 * 1024)
    const fetchImpl: KanonFetch = async () => ({
      ok: true,
      status: 200,
      headers: { get: (name: string) => headers[name.toLowerCase()] ?? null },
      body: new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            if (read >= total) return controller.close()
            read += piece.byteLength
            controller.enqueue(piece)
          },
        },
        { highWaterMark: 0 }
      ),
      arrayBuffer: async () => {
        throw new Error('the body must be streamed')
      },
    })
    return { fetchImpl, read: () => read }
  }

  it('F13: stops reading an artifact body at the size cap, and refuses a Content-Length over it unread', async () => {
    const base = 'https://artifacts.example/kanon/v2'
    const huge = streamingFetch(4 * MAX_ARTIFACT_BYTES)
    const prover = await new KanonProverProvider(config({ artifactBaseUrl: base }), huge.fetchImpl).proverFor(client().c, 'wyedu', 1)
    await expect(prover.prove({} as never)).rejects.toMatchObject({ code: 'artifactTooLarge' })
    expect(huge.read()).toBeLessThanOrEqual(2 * (MAX_ARTIFACT_BYTES + 1024 * 1024))

    const declared = streamingFetch(1, { 'content-length': String(MAX_ARTIFACT_BYTES + 1) })
    const p2 = await new KanonProverProvider(config({ artifactBaseUrl: base }), declared.fetchImpl).proverFor(client().c, 'wyedu', 1)
    await expect(p2.prove({} as never)).rejects.toMatchObject({ code: 'artifactTooLarge' })
    expect(declared.read()).toBe(0)
  })

  it('refuses a chain whose VKEY_HASH the sdk does not pin', async () => {
    const base = 'https://artifacts.example/kanon/v2'
    await expect(
      new KanonProverProvider(config({ artifactBaseUrl: base }), fakeFetch({}).fetchImpl).proverFor(client(`0x${'cd'.repeat(32)}`).c, 'wyedu', 1)
    ).rejects.toMatchObject({ code: 'artifactMismatch' })
  })

  it('crypto-1: ignores a host manifest that vouches for hostile artifacts and checks them against the pinned hashes', async () => {
    const base = 'https://artifacts.example/kanon/v2'
    const evilZkey = new Uint8Array([4, 5, 6])
    const evilWasm = new Uint8Array([1, 2, 3])
    const host = fakeFetch({
      [`${base}/manifest.json`]: { vkeyHash, zkeySha256: sha256(evilZkey).slice(2), wasmSha256: sha256(evilWasm).slice(2), files: pinned.files },
      [`${base}/${pinned.files.wasm}`]: evilWasm,
      [`${base}/${pinned.files.zkey}`]: evilZkey,
    })
    const prover = await new KanonProverProvider(config({ artifactBaseUrl: `${base}/` }), host.fetchImpl).proverFor(client().c, 'wyedu', 1)
    expect(prover).toBeInstanceOf(SnarkjsKanonProver)
    expect((prover as SnarkjsKanonProver).circuit).toBe(pinned)
    await expect(prover.prove({} as never)).rejects.toMatchObject({ code: 'artifactMismatch' })
    expect(host.urls).toEqual([`${base}/${pinned.files.wasm}`, `${base}/${pinned.files.zkey}`])
  })
})

class MemoryRecord {
  public constructor(
    public readonly id: string,
    public content: Record<string, unknown>,
    public tags: Record<string, unknown>
  ) {}

  public setTags(tags: Record<string, unknown>): void {
    this.tags = { ...tags }
  }

  public copy(): MemoryRecord {
    return new MemoryRecord(this.id, structuredClone(this.content), { ...this.tags })
  }
}

class MemoryGenericRecords {
  public readonly records = new Map<string, MemoryRecord>()
  private next = 0

  public async save({ content, tags }: { content: Record<string, unknown>; tags: Record<string, unknown> }): Promise<MemoryRecord> {
    const record = new MemoryRecord(`r${this.next++}`, structuredClone(content), { ...tags })
    this.records.set(record.id, record)
    return record.copy()
  }

  public async findById(id: string): Promise<MemoryRecord | null> {
    return this.records.get(id)?.copy() ?? null
  }

  public async update(record: MemoryRecord): Promise<void> {
    if (!this.records.has(record.id)) throw new Error('missing')
    this.records.set(record.id, record.copy())
  }

  public async deleteById(id: string): Promise<void> {
    this.records.delete(id)
  }

  public async findAllByQuery(query: Record<string, string>): Promise<MemoryRecord[]> {
    return [...this.records.values()].filter((r) => Object.entries(query).every(([k, v]) => r.tags[k] === v)).map((r) => r.copy())
  }
}

describe('KanonRevocationSyncService', () => {
  let poseidon: KanonPoseidon
  let zeros: bigint[]

  beforeAll(async () => {
    poseidon = await loadKanonPoseidon()
    zeros = zeroHashes(poseidon)
  })

  function tree(leaves: bigint[]): RevocationChunk {
    const chunkLeaves = new Array<bigint>(CHUNK_SIZE).fill(0n)
    leaves.forEach((l, i) => (chunkLeaves[i] = l))
    const chunk: RevocationChunk = { chunkIndex: 0, leaves: chunkLeaves, upperSiblings: zeros.slice(8, 24), root: 0n, revEpoch: 0, nextIndex: leaves.length }
    chunk.root = rootFromPath(poseidon, 0, chunkLeaves[0], pathFromChunk(poseidon, 0, chunk))
    return chunk
  }

  function setup(chain: { leaves: bigint[]; logs: { index: number; leaf: bigint }[]; leafAt?: (i: number) => bigint }): {
    ctx: ReturnType<typeof fakeContext>
    sync: KanonRevocationSyncService
    store: MemoryGenericRecords
    client: Record<string, ReturnType<typeof vi.fn>>
  } {
    const chunk = tree(chain.leaves)
    const client = {
      getLatestBlock: vi.fn(async () => ({ number: 12_000, timestamp: Math.floor(Date.now() / 1000) })),
      findLeafInserted: vi.fn(async (_id: string, from: number, to: number) =>
        chain.logs.filter(() => from <= 11_000 && 11_000 <= to).map((l) => ({ ...l, blockNumber: 11_000, txHash: '0x' }))
      ),
      getRevocationLeaf: vi.fn(async (_id: string, i: number) => (chain.leafAt ?? ((k: number): bigint => chunk.leaves[k]))(i)),
      getRevocationRegistryState: vi.fn().mockResolvedValue({ exists: true, circuit: 1, nextIndex: chunk.nextIndex, revokedCount: 0, revEpoch: 0, revEpochStartedAt: 0, createdAt: 0, root: chunk.root }),
      getRevocationChunk: vi.fn().mockResolvedValue(chunk),
    }
    const ctx = fakeContext(client as unknown as Partial<KanonV2Client>)
    const store = new MemoryGenericRecords()
    ctx.registered.set(GenericRecordsApi, store)
    return { ctx, sync: new KanonRevocationSyncService(ctx.service), store, client }
  }

  async function storeRecord(ctx: ReturnType<typeof fakeContext>, extra: Partial<KanonRevocationRecordContent>): Promise<void> {
    await saveRevocationRecord(ctx.agentContext, {
      version: KANON_REVOCATION_RECORD_VERSION,
      credDefId: CRED_DEF_ID,
      linkSecretId: 'ls',
      blind: '1',
      commitment: '2',
      requestNonce: '3',
      startBlock: 100,
      state: 'activating',
      credentialId: 'cred-1',
      storedAt: Date.now(),
      leaf: '777',
      ...extra,
    })
  }

  it('activates from LeafInserted in 5000 block pages, then syncs a path that hashes to the root', async () => {
    const { ctx, sync, client } = setup({ leaves: [5n, 777n, 9n], logs: [{ index: 1, leaf: 777n }] })
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1, syncedBlock: 12_000 })
    const pages = client.findLeafInserted.mock.calls.map((c) => [c[1], c[2]])
    expect(pages[0]).toEqual([100, 5099])
    expect(pages.every(([from, to]) => (to as number) - (from as number) < 5000)).toBe(true)
    expect(client.getRevocationLeaf).not.toHaveBeenCalled()
    expect(client.getRevocationChunk).toHaveBeenCalledWith(CRED_DEF_ID, 0)

    const { synced, record } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(record.content.circuit).toBe(1)
    expect(rootFromPath(poseidon, 1, 777n, synced.path)).toBe(synced.root)
  })

  it('stays activating and moves its checkpoint, then fails after an hour', async () => {
    const { ctx, sync, store } = setup({ leaves: [5n], logs: [] })
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'activating' })
    expect([...store.records.values()][0].content.startBlock).toBe(11_990)
    await expect(sync.proofMaterial(ctx.agentContext, 'cred-1')).rejects.toMatchObject({ code: 'credential_activating' })

    const old = setup({ leaves: [5n], logs: [] })
    await storeRecord(old.ctx, { storedAt: Date.now() - ACTIVATION_TIMEOUT_MS - 1 })
    expect(await old.sync.refresh(old.ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringMatching(/^revocation registration failed/) })
  })

  it('marks a zero leaf revoked and refuses to prove it', async () => {
    const { ctx, sync } = setup({ leaves: [5n, 0n], logs: [{ index: 1, leaf: 777n }] })
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'revoked', leafIndex: 1 })
    await expect(sync.proofMaterial(ctx.agentContext, 'cred-1')).rejects.toMatchObject({ code: 'credential_revoked' })
  })

  it('fails when the logged index holds another leaf', async () => {
    const { ctx, sync } = setup({ leaves: [5n, 6n], logs: [{ index: 1, leaf: 777n }] })
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringContaining('leaf at index 1') })
  })

  interface LiveChain {
    leaves: bigint[]
    logs: { index: number; leaf: bigint; blockNumber: number }[]
    head?: number
  }

  function liveSetup(chain: LiveChain): ReturnType<typeof setup> {
    const now = (): number => Math.floor(Date.now() / 1000)
    const client = {
      getLatestBlock: vi.fn(async () => ({ number: chain.head ?? 12_000, timestamp: now() })),
      findLeafInserted: vi.fn(async (_id: string, from: number, to: number) =>
        chain.logs.filter((l) => from <= l.blockNumber && l.blockNumber <= to).map((l) => ({ ...l, txHash: '0x' }))
      ),
      getRevocationLeaf: vi.fn(async () => {
        throw new Error('leafAt names the exact index to the RPC')
      }),
      getRevocationRegistryState: vi.fn(async () => {
        const chunk = tree(chain.leaves)
        return { exists: true, circuit: 1, nextIndex: chunk.nextIndex, revokedCount: 0, revEpoch: 0, revEpochStartedAt: 0, createdAt: 0, root: chunk.root }
      }),
      getRevocationChunk: vi.fn(async () => tree(chain.leaves)),
    }
    const ctx = fakeContext(client as unknown as Partial<KanonV2Client>)
    const store = new MemoryGenericRecords()
    ctx.registered.set(GenericRecordsApi, store)
    return { ctx, sync: new KanonRevocationSyncService(ctx.service), store, client }
  }

  function stored(store: MemoryGenericRecords): KanonRevocationRecordContent {
    return [...store.records.values()][0].content as unknown as KanonRevocationRecordContent
  }

  it('F53: a credential failed by the 1 hour timeout goes active once its leaf is mined, through refreshAll', async () => {
    const chain: LiveChain = { leaves: [5n], logs: [] }
    const { ctx, sync, store } = liveSetup(chain)
    await storeRecord(ctx, { storedAt: Date.now() - ACTIVATION_TIMEOUT_MS - 1 })
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringMatching(/within 60 minutes/) })
    await expect(sync.proofMaterial(ctx.agentContext, 'cred-1')).rejects.toMatchObject({ code: 'credential_failed' })
    expect(stored(store).startBlock).toBe(11_990)

    chain.head = 12_500
    chain.leaves = [5n, 777n]
    chain.logs = [{ index: 1, leaf: 777n, blockNumber: 12_300 }]
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([expect.objectContaining({ state: 'active', leafIndex: 1 })])
    expect(stored(store).error).toBeUndefined()
    const { synced } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(rootFromPath(poseidon, 1, 777n, synced.path)).toBe(synced.root)
  })

  it('F53: the checkpoint never moves past the head the log scan really reached', async () => {
    const chain: LiveChain = { leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 1_500 }], head: 1_400 }
    const { ctx, sync, client } = liveSetup(chain)
    client.getLatestBlock.mockImplementationOnce(async () => ({ number: 2_000, timestamp: Math.floor(Date.now() / 1000) }))
    await storeRecord(ctx, {})
    let status = await sync.refresh(ctx.agentContext, 'cred-1')
    for (let i = 0; i < 3 && status?.state !== 'active'; i++) status = await sync.refresh(ctx.agentContext, 'cred-1')
    expect(status).toMatchObject({ state: 'active', leafIndex: 1 })
  })

  it('F73: one lying sync that zeroes the leaf does not stick, the next honest read makes it active again', async () => {
    const chain: LiveChain = { leaves: [5n, 777n, 9n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1 })

    chain.leaves = [5n, 0n, 9n]
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'revoked' })
    chain.leaves = [5n, 777n, 9n]
    const { record } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(record.content).toMatchObject({ state: 'active', leafIndex: 1 })
  })

  it('the timer leaves a confirmed revoked credential alone, a no-arg syncRevocation reads it again', async () => {
    const chain: LiveChain = { leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, client } = liveSetup(chain)
    await storeRecord(ctx, { state: 'revoked', leafIndex: 1, revokedConfirmed: true })
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([])
    expect(client.getRevocationChunk).not.toHaveBeenCalled()

    const api = new KanonApi(ctx.agentContext, sync, {} as never)
    expect(await api.syncRevocation()).toEqual([expect.objectContaining({ credentialId: 'cred-1', state: 'active', leafIndex: 1, syncedBlock: 12_000 })])
    expect(await api.revocationStatus('cred-1')).toMatchObject({ state: 'active' })
  })

  it('returns a stale RPC head as syncError and keeps the stored state, the next fresh sync clears it', async () => {
    const chain: LiveChain = { leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, store, client } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1, syncedBlock: 12_000 })
    const before = structuredClone(stored(store))

    chain.head = 12_100
    client.getLatestBlock.mockImplementation(async () => ({ number: 12_100, timestamp: Math.floor(Date.now() / 1000) - 120 }))
    const stale = await sync.refresh(ctx.agentContext, 'cred-1')
    expect(stale).toEqual({ ...(await sync.status(ctx.agentContext, 'cred-1')), syncError: { code: 'staleHead', message: expect.stringContaining('the Kanon RPC is behind') } })
    expect(stale).toMatchObject({ state: 'active', syncedBlock: 12_000 })
    expect(stored(store)).toEqual(before)
    expect(await sync.status(ctx.agentContext, 'cred-1')).not.toHaveProperty('syncError')

    client.getLatestBlock.mockImplementation(async () => ({ number: 12_100, timestamp: Math.floor(Date.now() / 1000) }))
    const fresh = await sync.refresh(ctx.agentContext, 'cred-1')
    expect(fresh).toMatchObject({ state: 'active', syncedBlock: 12_100 })
    expect(fresh).not.toHaveProperty('syncError')
  })

  it('F73: a truly revoked leaf stays revoked on every read', async () => {
    const { ctx, sync } = liveSetup({ leaves: [5n, 0n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] })
    await storeRecord(ctx, {})
    for (let i = 0; i < 3; i++) expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'revoked', leafIndex: 1 })
    await expect(sync.proofMaterial(ctx.agentContext, 'cred-1')).rejects.toMatchObject({ code: 'credential_revoked' })
  })

  it('F73: a forged LeafInserted that pinned a wrong index is dropped, and activation runs again from the request block', async () => {
    const chain: LiveChain = { leaves: [5n, 777n, 9n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, client } = liveSetup(chain)
    await storeRecord(ctx, { issuedStartBlock: 50 })
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 1 })

    chain.leaves = [5n, 6n, 9n, 777n]
    chain.logs = [{ index: 3, leaf: 777n, blockNumber: 11_000 }]
    client.findLeafInserted.mockClear()
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 3 })
    expect(client.findLeafInserted.mock.calls[0][1]).toBe(50)
    const { synced } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(rootFromPath(poseidon, 3, 777n, synced.path)).toBe(synced.root)
  })

  it('F73: a forged LeafInserted that names a revoked index does not pin the credential there, the next sync moves it to its live index', async () => {
    const chain: LiveChain = { leaves: [5n, 0n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, store, client } = liveSetup(chain)
    await storeRecord(ctx, { issuedStartBlock: 50 })
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'revoked', leafIndex: 1 })
    expect(stored(store).revokedConfirmed).toBeUndefined()

    chain.logs = [{ index: 2, leaf: 777n, blockNumber: 11_000 }]
    client.findLeafInserted.mockClear()
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([expect.objectContaining({ state: 'active', leafIndex: 2 })])
    expect(client.findLeafInserted.mock.calls[0][1]).toBe(50)
    expect(stored(store).revokedConfirmed).toBeUndefined()
    const { synced } = await sync.proofMaterial(ctx.agentContext, 'cred-1')
    expect(rootFromPath(poseidon, 2, 777n, synced.path)).toBe(synced.root)
  })

  it('F73: activation skips a forged log whose slot is 0 or another leaf when the live log is also there', async () => {
    const chain: LiveChain = {
      leaves: [5n, 0n, 6n, 777n],
      logs: [
        { index: 1, leaf: 777n, blockNumber: 10_000 },
        { index: 2, leaf: 777n, blockNumber: 10_500 },
        { index: 3, leaf: 777n, blockNumber: 11_000 },
      ],
    }
    const { ctx, sync } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 3 })
  })

  it('F73: a revoked credential is rescanned once, then the timer leaves it alone', async () => {
    const { ctx, sync, store, client } = liveSetup({ leaves: [5n, 0n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] })
    await storeRecord(ctx, {})
    await sync.refresh(ctx.agentContext, 'cred-1')
    expect(client.findLeafInserted).toHaveBeenCalledTimes(3)
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([expect.objectContaining({ state: 'revoked', leafIndex: 1 })])
    expect(client.findLeafInserted).toHaveBeenCalledTimes(6)
    expect(stored(store).revokedConfirmed).toBe(true)
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([])
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'revoked', leafIndex: 1 })
    expect(client.findLeafInserted).toHaveBeenCalledTimes(6)
  })

  it('takes the circuit from the registryOf read checked against the chunk, on every sync', async () => {
    const chain: LiveChain = { leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync, store, client } = liveSetup(chain)
    const honest = client.getRevocationRegistryState.getMockImplementation() as (...args: unknown[]) => Promise<Record<string, unknown>>
    client.getRevocationRegistryState.mockImplementationOnce(async (...args: unknown[]) => ({ ...(await honest(...args)), circuit: 7 }))
    await storeRecord(ctx, {})
    await sync.refresh(ctx.agentContext, 'cred-1')
    expect(stored(store).circuit).toBe(7)
    await sync.refresh(ctx.agentContext, 'cred-1')
    expect(stored(store).circuit).toBe(1)
    expect(client.getRevocationRegistryState.mock.calls.every((c) => c[1] === 12_000)).toBe(true)
  })

  it('F73: a credential failed on a leaf mismatch at activation recovers once the RPC answers honestly', async () => {
    const chain: LiveChain = { leaves: [5n, 6n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] }
    const { ctx, sync } = liveSetup(chain)
    await storeRecord(ctx, {})
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: expect.stringContaining('leaf at index 1') })

    chain.leaves = [5n, 6n, 777n]
    chain.logs = [{ index: 2, leaf: 777n, blockNumber: 11_000 }]
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'active', leafIndex: 2 })
  })

  it('F53: a credential that failed before it had a leaf stays failed and is never read', async () => {
    const { ctx, sync, client } = liveSetup({ leaves: [5n], logs: [] })
    await storeRecord(ctx, { state: 'failed', leaf: undefined, error: 'credDefMismatch' })
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([])
    expect(await sync.refresh(ctx.agentContext, 'cred-1')).toMatchObject({ state: 'failed', error: 'credDefMismatch' })
    expect(client.getLatestBlock).not.toHaveBeenCalled()
  })

  it('F53: deleting the credential deletes its KNR-2 record, so it is never synced again', async () => {
    const { ctx, sync, store, client } = liveSetup({ leaves: [5n, 777n], logs: [{ index: 1, leaf: 777n, blockNumber: 11_000 }] })
    await storeRecord(ctx, {})
    const inner = { deleteCredential: vi.fn(async () => undefined) }
    const holder = new KanonWrappedAnonCredsHolderService(inner as never, ctx.service, sync, {} as never)
    await holder.deleteCredential(ctx.agentContext, 'cred-1')
    expect(inner.deleteCredential).toHaveBeenCalledWith(ctx.agentContext, 'cred-1')
    expect(store.records.size).toBe(0)
    expect(await sync.refreshAll(ctx.agentContext)).toEqual([])
    expect(client.getLatestBlock).not.toHaveBeenCalled()
  })

  it('calls a credential with no record unbound', async () => {
    const { ctx, sync } = setup({ leaves: [], logs: [] })
    expect(await sync.status(ctx.agentContext, 'nope')).toBeNull()
    await expect(sync.proofMaterial(ctx.agentContext, 'nope')).rejects.toMatchObject({ code: 'unbound' })
  })
})

describe('KanonWrappedAnonCredsHolderService.createProof (F9)', () => {
  const ORG_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
  const ORG_B = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
  const credDefIn = (vdr: string, org: string, uuid: string): string => `did:kanon:${vdr}:org:${org}/anoncreds/v0/CLAIM_DEF/${uuid}`

  async function prove(credDefs: { id: string; circuit: number }[]): Promise<{
    wire: ReturnType<typeof decodeNonRevocationWire>
    inputs: Map<string, KanonCircuitInput[]>
    proverFor: ReturnType<typeof vi.fn>
  }> {
    const inputs = new Map<string, KanonCircuitInput[]>()
    const provers = new Map<string, KanonProver>()
    const proverFor = vi.fn(async (_client: unknown, vdr: string, circuit: number) => {
      const key = `${vdr}:${circuit}`
      let p = provers.get(key)
      if (p === undefined) {
        p = {
          prove: async (input) => {
            inputs.set(key, [...(inputs.get(key) ?? []), input])
            return { proof: new Array(8).fill(String(circuit)), publicSignals: publicSignalsOf(input) }
          },
        }
        provers.set(key, p)
      }
      return p
    })
    const byCredential = new Map(credDefs.map((d, i) => [`cred-${i}`, d]))
    const sync = {
      proofMaterial: async (_ctx: unknown, credentialId: string) => ({
        record: {
          content: {
            circuit: (byCredential.get(credentialId) as { circuit: number }).circuit,
            linkSecretId: 'ls',
            blind: '7',
            leafIndex: 0,
            attrNames: ['name'],
            encodedValues: { name: '11' },
          },
        },
        synced: { root: 1n, path: new Array(24).fill(0n) },
      }),
    }
    const ctx = fakeContext({ getRevocationOf: async () => ({ status: 'APPROVED', revRegId: 'r' }) } as unknown as Partial<KanonV2Client>)
    ctx.registered.set(AnonCredsLinkSecretRepository, { getByLinkSecretId: async () => ({ linkSecretId: 'ls', value: '123456789' }) })
    const inner = { createProof: vi.fn(async (_ctx: unknown, o: { selectedCredentials: { selfAttestedAttributes: Record<string, string> } }) => o) }
    const holder = new KanonWrappedAnonCredsHolderService(inner as never, ctx.service, sync as never, { proverFor } as never)
    const attributes = Object.fromEntries(
      credDefs.map((d, i) => [`a${i}`, { credentialId: `cred-${i}`, revealed: true, credentialInfo: { credentialDefinitionId: d.id } }])
    )
    const proofRequest = {
      name: 'p',
      version: '1',
      nonce: '5',
      requested_attributes: { ...Object.fromEntries(credDefs.map((_d, i) => [`a${i}`, { name: 'name' }])), kanon_nonrev: { name: 'kanon_nonrev' } },
      requested_predicates: {},
    }
    const out = (await holder.createProof(ctx.agentContext, {
      proofRequest,
      selectedCredentials: { attributes, predicates: {}, selfAttestedAttributes: {} },
    } as never)) as unknown as { selectedCredentials: { selfAttestedAttributes: Record<string, string> } }
    return { wire: decodeNonRevocationWire(out.selectedCredentials.selfAttestedAttributes.kanon_nonrev), inputs, proverFor }
  }

  it.each([
    ['two VDRs', [{ id: credDefIn('wyedu', ORG_A, '1c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 1 }, { id: credDefIn('ncedu', ORG_B, '2c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 1 }]],
    ['two circuits in one VDR', [{ id: credDefIn('wyedu', ORG_A, '1c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 1 }, { id: credDefIn('wyedu', ORG_A, '3c6e9d2a-5b7f-4c3e-8a9d-0e1f2a3b4c5d'), circuit: 2 }]],
  ])('proves %s in one presentation, each entry with its own tree prover and one shared tag', async (_name, credDefs) => {
    const { wire, inputs, proverFor } = await prove(credDefs)
    const keys = credDefs.map((d) => `${(parseKanonObjectId(d.id) as { vdr: string }).vdr}:${d.circuit}`)
    expect(proverFor.mock.calls.map((c) => `${c[1]}:${c[2]}`)).toEqual(keys)
    expect(wire.entries.map((e) => e.credDefId)).toEqual(credDefs.map((d) => d.id))
    credDefs.forEach((d, i) => {
      const seen = inputs.get(keys[i]) as KanonCircuitInput[]
      expect(seen).toHaveLength(1)
      expect(seen[0].credDefFelt).toBe(credDefFeltOf(d.id))
      expect(wire.entries[i].proof).toEqual(new Array(8).fill(String(d.circuit)))
      expect(String(seen[0].tagSalt)).toBe(wire.tagSalt)
      expect(String(seen[0].presentationTag)).toBe(wire.presentationTag)
    })
  })
})

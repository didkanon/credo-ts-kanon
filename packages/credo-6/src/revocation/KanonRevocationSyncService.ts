import type { KanonCredentialRevocationState, KanonRevocationRecord, KanonRevocationRecordContent } from './records'
import type { KanonHolderReader, KanonPoseidon, KanonV2Client, SyncedCredential } from '@ajna-inc/kanon-sdk/v2'
import type { AgentContext } from '@credo-ts/core'

import {
  ACTIVATION_START_BLOCK_OFFSET,
  CHUNK_SIZE,
  KanonRevocationError,
  LOG_PAGE_BLOCKS,
  chunkIndexOf,
  syncCredential,
} from '@ajna-inc/kanon-sdk/v2'

import { KanonClientService } from '../ledger'
import { redactUrls } from '../ledger/errors'

import { kanonPoseidon } from './poseidon'
import { findRevocationRecord, findRevocationRecords, updateRevocationRecord } from './records'

export const ACTIVATION_TIMEOUT_MS = 60 * 60 * 1000

export interface KanonCredentialRevocationStatus {
  credentialId: string
  credDefId: string
  state: KanonCredentialRevocationState
  leafIndex?: number
  syncedBlock?: number
  /** Unix seconds on chain, known once the credential was synced. */
  issuedAt?: number
  /** Unix seconds on chain, only on a revoked credential. */
  revokedAt?: number
  /** Why the credential failed to activate. Stored with the record. */
  error?: string
  /** Why this sync failed. Never stored, the state stays as it was. `staleHead` means the Kanon RPC is behind. */
  syncError?: { code: string; message: string }
}

export interface KanonProofMaterial {
  record: KanonRevocationRecord
  synced: SyncedCredential
}

function statusOf(record: KanonRevocationRecord): KanonCredentialRevocationStatus {
  const c = record.content
  return {
    credentialId: c.credentialId ?? '',
    credDefId: c.credDefId,
    state: c.state,
    ...(c.leafIndex === undefined ? {} : { leafIndex: c.leafIndex }),
    ...(c.syncedBlock === undefined ? {} : { syncedBlock: c.syncedBlock }),
    ...(c.issuedAt === undefined ? {} : { issuedAt: c.issuedAt }),
    ...(c.revokedAt === undefined ? {} : { revokedAt: c.revokedAt }),
    ...(c.error === undefined ? {} : { error: c.error }),
  }
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

function isLeafMismatch(e: unknown): e is KanonRevocationError {
  return e instanceof KanonRevocationError && e.code === 'leafMismatch'
}

interface LeafScan {
  index?: number
  /** The first logged index whose slot does not hold the leaf. */
  mismatch?: number
  head: number
}

/**
 * Scans LeafInserted by the cred def topic from `startBlock` to the head and checks every hit against its chunk slot,
 * so the RPC never learns the exact index (F71). Leaf values are public, so a forged log can name any index: the scan
 * stops only at a slot that holds this leaf, revoked or not.
 */
async function scanLeafInserted(client: KanonV2Client, credDefId: string, leaf: bigint, startBlock: number): Promise<LeafScan> {
  const head = (await client.getLatestBlock()).number
  const scan: LeafScan = { head }
  for (let from = startBlock; from <= head; from += LOG_PAGE_BLOCKS) {
    const to = Math.min(head, from + LOG_PAGE_BLOCKS - 1)
    for (const hit of (await client.findLeafInserted(credDefId, from, to)).filter((l) => l.leaf === leaf)) {
      const slot = (await client.getRevocationChunk(credDefId, chunkIndexOf(hit.index))).leaves[hit.index & (CHUNK_SIZE - 1)]
      if (slot === leaf) return { ...scan, index: hit.index }
      scan.mismatch ??= hit.index
    }
  }
  return scan
}

/** Captures the circuit of the registryOf read `syncCredential` checks against the chunk at the same block. */
function circuitReader(client: KanonV2Client): { reader: KanonHolderReader; circuit: () => number | undefined } {
  let circuit: number | undefined
  const reader: KanonHolderReader = {
    getLatestBlock: () => client.getLatestBlock(),
    findLeafInserted: (credDefId, fromBlock, toBlock) => client.findLeafInserted(credDefId, fromBlock, toBlock),
    getRevocationRegistryState: async (credDefId, blockTag) => {
      const state = await client.getRevocationRegistryState(credDefId, blockTag)
      circuit = state.circuit
      return state
    },
    getRevocationChunk: (credDefId, chunkIndex, blockTag) => client.getRevocationChunk(credDefId, chunkIndex, blockTag),
  }
  return { reader, circuit: () => circuit }
}

function restartActivation(c: KanonRevocationRecordContent): void {
  delete c.leafIndex
  delete c.circuit
  delete c.syncedBlock
  delete c.root
  delete c.revEpoch
  delete c.issuedAt
  delete c.revokedAt
  c.startBlock = c.issuedStartBlock ?? c.startBlock
  c.state = 'activating'
}

/** Holder activation and chunk sync (REVOCATION.md section 6 steps 3 and 4). Reads RPC only. */
export class KanonRevocationSyncService {
  private readonly locks = new Map<string, Promise<unknown>>()
  private timer?: ReturnType<typeof setInterval>

  public constructor(private readonly clientService: KanonClientService) {}

  public start(agentContext: AgentContext): void {
    this.stop()
    const run = (): void => {
      this.refreshAll(agentContext).catch((e: unknown) => agentContext.config.logger.warn(`kanon revocation sync failed: ${message(e)}`))
    }
    setTimeout(run, 0).unref?.()
    const interval = this.clientService.config.revocationSyncIntervalMs
    if (interval > 0) {
      this.timer = setInterval(run, interval)
      this.timer.unref?.()
    }
  }

  public stop(): void {
    if (this.timer !== undefined) clearInterval(this.timer)
    this.timer = undefined
  }

  public async status(agentContext: AgentContext, credentialId: string): Promise<KanonCredentialRevocationStatus | null> {
    const record = await findRevocationRecord(agentContext, { credentialId })
    return record === null ? null : statusOf(record)
  }

  public async refresh(agentContext: AgentContext, credentialId: string): Promise<KanonCredentialRevocationStatus | null> {
    return this.locked(credentialId, async () => {
      const record = await findRevocationRecord(agentContext, { credentialId })
      if (record === null) return null
      try {
        await this.sync(agentContext, record)
        return statusOf(record)
      } catch (e) {
        const text = redactUrls(message(e))
        agentContext.config.logger.warn(`kanon revocation sync of ${credentialId} failed: ${text}`)
        const stored = await findRevocationRecord(agentContext, { credentialId })
        if (stored === null) return null
        return { ...statusOf(stored), syncError: { code: e instanceof KanonRevocationError ? e.code : 'rpcError', message: text } }
      }
    })
  }

  /** Revoked credentials too: they can still answer a request about a past date. */
  public async refreshAll(agentContext: AgentContext): Promise<KanonCredentialRevocationStatus[]> {
    const records = [
      ...(await findRevocationRecords(agentContext, { state: 'activating' })),
      ...(await findRevocationRecords(agentContext, { state: 'active' })),
      ...(await findRevocationRecords(agentContext, { state: 'revoked' })),
      ...(await findRevocationRecords(agentContext, { state: 'failed' })).filter((r) => r.content.leaf !== undefined),
    ]
    const out: KanonCredentialRevocationStatus[] = []
    for (const r of records) {
      const s = await this.refresh(agentContext, r.content.credentialId as string)
      if (s !== null) out.push(s)
    }
    return out
  }

  /** Fresh sync right before a proof. Throws without a leaf on chain. A revoked credential passes, its dates decide what it can prove. */
  public async proofMaterial(agentContext: AgentContext, credentialId: string): Promise<KanonProofMaterial> {
    return this.locked(credentialId, async () => {
      const record = await findRevocationRecord(agentContext, { credentialId })
      if (record === null) {
        throw new KanonRevocationError('unbound', `credential ${credentialId} has no Kanon holder commitment, it cannot prove non-revocation`)
      }
      const synced = await this.sync(agentContext, record)
      if (synced === null) {
        const { state } = record.content
        const detail = record.content.error === undefined ? '' : `: ${record.content.error}`
        throw new KanonRevocationError(`credential_${state}`, `credential ${credentialId} is ${state}${detail}`)
      }
      return { record, synced }
    })
  }

  // Only a credential with no leaf (credDefMismatch, unsupportedCredential) is final. The chain is the authority, so
  // revoked and failed records are read again: one wrong RPC answer must not brick a live credential (F53, F73).
  private async sync(agentContext: AgentContext, record: KanonRevocationRecord): Promise<SyncedCredential | null> {
    const c = record.content
    if (c.leaf === undefined) return null
    const client = await this.clientService.client()
    const poseidon = await kanonPoseidon(this.clientService.config)
    const leaf = BigInt(c.leaf)

    if (c.leafIndex !== undefined) {
      try {
        return await this.syncLeaf(agentContext, record, client, poseidon, leaf)
      } catch (e) {
        if (!isLeafMismatch(e)) throw e
        restartActivation(c)
      }
    }
    if (!(await this.activate(agentContext, record, client, leaf))) return null
    return this.syncLeaf(agentContext, record, client, poseidon, leaf)
  }

  private async activate(agentContext: AgentContext, record: KanonRevocationRecord, client: KanonV2Client, leaf: bigint): Promise<boolean> {
    const c = record.content
    const scan = await scanLeafInserted(client, c.credDefId, leaf, c.startBlock)
    if (scan.index === undefined && scan.mismatch !== undefined) {
      c.state = 'failed'
      c.error = `revocation registration failed: leaf at index ${scan.mismatch} is not this credential's leaf`
      await updateRevocationRecord(agentContext, record)
      return false
    }
    if (scan.index === undefined) {
      c.startBlock = Math.max(c.startBlock, scan.head - ACTIVATION_START_BLOCK_OFFSET)
      if (c.state !== 'failed' && Date.now() - (c.storedAt ?? Date.now()) > ACTIVATION_TIMEOUT_MS) {
        c.state = 'failed'
        c.error = `revocation registration failed: no LeafInserted for this credential within ${ACTIVATION_TIMEOUT_MS / 60000} minutes`
      }
      await updateRevocationRecord(agentContext, record)
      return false
    }
    c.leafIndex = scan.index
    c.state = 'active'
    delete c.error
    return true
  }

  private async syncLeaf(
    agentContext: AgentContext,
    record: KanonRevocationRecord,
    client: KanonV2Client,
    poseidon: KanonPoseidon,
    leaf: bigint
  ): Promise<SyncedCredential> {
    const c = record.content
    const { reader, circuit } = circuitReader(client)
    const synced = await syncCredential(reader, poseidon, { credDefId: c.credDefId, leafIndex: c.leafIndex as number, leaf })
    c.syncedBlock = synced.blockNumber
    c.root = synced.root.toString()
    c.revEpoch = synced.revEpoch
    c.circuit = circuit()
    c.issuedAt = Number(synced.issuedAt)
    if (synced.revoked) c.revokedAt = Number(synced.revokedAt)
    else delete c.revokedAt
    c.state = synced.revoked ? 'revoked' : 'active'
    await updateRevocationRecord(agentContext, record)
    return synced
  }

  private async locked<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(key) ?? Promise.resolve()
    const run = previous.then(fn, fn)
    const tail = run.catch(() => undefined)
    this.locks.set(key, tail)
    try {
      return await run
    } finally {
      if (this.locks.get(key) === tail) this.locks.delete(key)
    }
  }
}

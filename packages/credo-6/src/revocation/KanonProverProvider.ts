import type { KanonProofVerifier } from '../KanonModuleConfig'
import type { KanonPinnedCircuit, KanonProof, KanonProver, KanonV2Client } from '@ajna-inc/kanon-sdk/v2'

import { KanonRevocationError, SnarkjsKanonProver, assertCircuitMatchesVerifier, pinnedCircuit, publicSignalsOf } from '@ajna-inc/kanon-sdk/v2'

import { KanonModuleConfig } from '../KanonModuleConfig'
import { redactUrls } from '../ledger/errors'

export interface KanonFetchResponse {
  ok: boolean
  status: number
  headers?: { get(name: string): string | null }
  body?: ReadableStream<Uint8Array> | null
  arrayBuffer(): Promise<ArrayBuffer>
}

export type KanonFetch = (url: string) => Promise<KanonFetchResponse>

/** The dev zkey is about 9 MB. The artifact host is untrusted, so a larger body is refused before it is buffered. */
export const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024

function hasCircuit(prover: KanonProver): prover is KanonProver & { circuit: KanonPinnedCircuit } {
  const c = (prover as { circuit?: unknown }).circuit
  return typeof c === 'object' && c !== null && typeof (c as { vkeyHash?: unknown }).vkeyHash === 'string'
}

/** `KanonProof.proof` (Solidity calldata order, b coordinates swapped) back to the snarkjs proof object. */
export function toSnarkjsProof(proof: readonly string[]): { pi_a: string[]; pi_b: string[][]; pi_c: string[]; protocol: 'groth16'; curve: 'bn128' } {
  const [a0, a1, b01, b00, b11, b10, c0, c1] = proof
  return { pi_a: [a0, a1, '1'], pi_b: [[b00, b01], [b10, b11], ['1', '0']], pi_c: [c0, c1, '1'], protocol: 'groth16', curve: 'bn128' }
}

/**
 * Applies the checks `SnarkjsKanonProver` makes itself to any other prover: the public signals must be the inputs
 * and the proof must verify against the pinned vkey, or it never leaves the wallet. A hostile zkey or prover can
 * leak the link secret through a proof that does not verify.
 */
function checkedProver(prover: KanonProver, circuit: KanonPinnedCircuit, verify: KanonProofVerifier): KanonProver {
  return {
    prove: async (input): Promise<KanonProof> => {
      const out = await prover.prove(input)
      const expected = publicSignalsOf(input)
      if (!Array.isArray(out.publicSignals) || out.publicSignals.length !== expected.length || out.publicSignals.some((v, i) => v !== expected[i])) {
        throw new KanonRevocationError('publicSignalMismatch', 'prover public signals differ from the inputs')
      }
      const proof = Array.isArray(out.proof) ? out.proof.map(String) : []
      if (proof.length !== 8 || !(await verify({ vkey: circuit.vkey, publicSignals: expected, proof }))) {
        throw new KanonRevocationError('proofInvalid', 'the proof does not verify against the pinned vkey, so it is not sent')
      }
      return { proof, publicSignals: expected }
    },
  }
}

/**
 * The prover for a tree's pinned circuit. Artifact hashes and the vkey come from the sdk's pinned table for the
 * on-chain VKEY_HASH, never from the artifact host (REVOCATION.md section 4, trusted setup).
 */
export class KanonProverProvider {
  private readonly checked = new Map<string, Promise<KanonProver>>()

  public constructor(
    private readonly config: KanonModuleConfig,
    private readonly fetchImpl: KanonFetch = (url) => fetch(url)
  ) {}

  public async proverFor(client: KanonV2Client, vdr: string, circuit: number): Promise<KanonProver> {
    const key = `${vdr}:${circuit}`
    let pending = this.checked.get(key)
    if (pending === undefined) {
      pending = this.build(client, vdr, circuit)
      this.checked.set(key, pending)
      pending.catch(() => this.checked.delete(key))
    }
    return pending
  }

  private async build(client: KanonV2Client, vdr: string, circuit: number): Promise<KanonProver> {
    const configured = this.config.prover
    const base = this.config.artifactBaseUrl
    if (configured === undefined && base === undefined) {
      throw new KanonRevocationError('noProver', 'set revocation.prover or revocation.artifactBaseUrl to prove KNR-2 non-revocation')
    }
    const { vkeyHash } = await client.getRevocationVerifier(circuit, vdr)
    const pinned = pinnedCircuit(vkeyHash)
    if (configured !== undefined) {
      if (configured instanceof SnarkjsKanonProver) {
        assertCircuitMatchesVerifier(configured.circuit, vkeyHash)
        return configured
      }
      if (hasCircuit(configured)) assertCircuitMatchesVerifier(configured.circuit, vkeyHash)
      const verify = this.config.proofVerifier
      if (verify === undefined) {
        throw new KanonRevocationError('noProofVerifier', 'a custom revocation.prover needs revocation.proofVerifier')
      }
      return checkedProver(configured, pinned, verify)
    }
    return new SnarkjsKanonProver({
      circuit: pinned,
      load: async (artifact) => this.bytes(`${base}/${pinned.files[artifact]}`),
    })
  }

  private async bytes(url: string): Promise<Uint8Array> {
    const response = await this.fetchImpl(url)
    if (!response.ok) throw new KanonRevocationError('artifactUnavailable', `GET ${redactUrls(url)} returned ${response.status}`)
    const tooLarge = (): KanonRevocationError =>
      new KanonRevocationError('artifactTooLarge', `GET ${redactUrls(url)} is larger than ${MAX_ARTIFACT_BYTES} bytes, which no pinned artifact is`)
    if (Number(response.headers?.get('content-length') ?? 0) > MAX_ARTIFACT_BYTES) throw tooLarge()
    if (response.body === undefined || response.body === null) {
      const whole = new Uint8Array(await response.arrayBuffer())
      if (whole.byteLength > MAX_ARTIFACT_BYTES) throw tooLarge()
      return whole
    }
    const reader = response.body.getReader()
    const parts: Uint8Array[] = []
    let total = 0
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > MAX_ARTIFACT_BYTES) {
        await reader.cancel().catch(() => undefined)
        throw tooLarge()
      }
      parts.push(value)
    }
    const out = new Uint8Array(total)
    let offset = 0
    for (const p of parts) {
      out.set(p, offset)
      offset += p.byteLength
    }
    return out
  }
}

import type { KanonModuleConfig } from '../KanonModuleConfig'
import type { KanonPoseidon } from '@ajna-inc/kanon-sdk/v2'

import { KanonRevocationError, LIVE, loadKanonPoseidon } from '@ajna-inc/kanon-sdk/v2'

const ATTRS = Array.from({ length: 16 }, (_, i) => BigInt(i + 1))

// circomlibjs 0.1.7 values, one per arity the circuit and the on-chain PoseidonT4 use.
const VECTORS: readonly [string, (p: KanonPoseidon) => bigint, bigint][] = [
  ['node', (p) => p.node(1n, 2n), 12448107141648110753339079111365879398049652284040593012870233782552794396784n],
  ['entry', (p) => p.entry(1n, 1n + (LIVE << 64n)), 369924826950614826195279512656876013421473229412376029860100704348978626057n],
  ['holderCommit', (p) => p.holderCommit(1n, 2n, 3n), 10266023746374885528328594239881974975172802969912107323175374864268567227695n],
  ['leaf', (p) => p.leaf(1n, ATTRS, 2n), 2776230956763368546243888016381374888758253784950728652014132730560565450753n],
  [
    'revealDigest',
    (p) => p.revealDigest(1n, ATTRS, [{ slot: 1, op: 1, thr: 5n }, { slot: 2, op: 2, thr: 6n }]),
    12445058204712023648018583428655971419092230511735323811596509713929666343431n,
  ],
  ['presentationTag', (p) => p.presentationTag(1n, 2n, 3n, 4n), 20389920601586145298693564035370382675193964273288120641373453184558128618254n],
]

const resolved = new WeakMap<KanonModuleConfig, Promise<KanonPoseidon>>()

async function checked(poseidon: KanonPoseidon): Promise<KanonPoseidon> {
  for (const [name, run, expected] of VECTORS) {
    let got: unknown
    try {
      got = run(poseidon)
    } catch (e) {
      got = e instanceof Error ? e.message : String(e)
    }
    if (got !== expected) {
      throw new KanonRevocationError('poseidonMismatch', `revocation.poseidon ${name} does not match the Kanon Poseidon, its leaves would never match the chain`)
    }
  }
  return poseidon
}

/** `revocation.poseidon` checked against the Kanon vectors once, or the sdk's circomlibjs Poseidon, which needs WebAssembly. */
export function kanonPoseidon(config: KanonModuleConfig): Promise<KanonPoseidon> {
  let pending = resolved.get(config)
  if (pending === undefined) {
    const given = config.poseidon
    pending = given === undefined ? loadKanonPoseidon() : (typeof given === 'function' ? given() : Promise.resolve(given)).then(checked)
    resolved.set(config, pending)
    pending.catch(() => resolved.delete(config))
  }
  return pending
}

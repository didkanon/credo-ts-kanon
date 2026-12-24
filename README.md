# credo-ts-kanon

Credo-ts plugin for the **Kanon v2 AnonCreds VDR**: one private Besu QBFT chain hosting many VDRs. Drops into Credo agents unmodified, no changes to `@credo-ts/anoncreds` or `anoncreds-rs`.

The repo holds two parallel builds of the same plugin, one per Credo-ts major:

| Folder | Credo-ts | npm dist-tag | Latest version |
|---|---|---|---|
| [`packages/credo-5`](./packages/credo-5/) | `@credo-ts/core ^0.5.17` | `credo-5` | `0.5.x` |
| [`packages/credo-6`](./packages/credo-6/) | `@credo-ts/core ^0.6.1 \|\| ^0.7.0` | `credo-6` + `latest` | `0.6.x` |

Both publish under the same npm name: **`@veridid/kanon`**. Pick the one that matches the Credo-ts version the host agent is built against.

## Install

For Credo-ts 0.5.x agents:
```bash
pnpm add @veridid/kanon@^0.5 ethers
```

For Credo-ts 0.6.x and 0.7.x agents:
```bash
pnpm add @veridid/kanon@beta ethers
```

`@veridid/kanon-sdk` (its `v2` entry point) is pulled in transitively. During development `pnpm.overrides` links the sibling `../sdk` checkout instead.
> The `0.5.x` and `0.6.x` versions of `@ajna-inc/*` on npm are v1. v2 is on npm as a beta of `@veridid/kanon` (Credo-ts 0.6 and 0.7) and `@veridid/kanon-sdk`. The Credo-ts 0.5 build is not published yet.


## What ships

Both packages expose the same surface and follow the Kanon v2 client spec (`contracts/docs/v2/CLIENT-SPEC.md`):

- `KanonDidRegistrar` and `KanonDidResolver` for `did:kanon:<vdr>:org:<uuid>`, with `kanon: { vdr, vdrActive, didStatus, orgStatus }` in the DID metadata
- `KanonAnonCredsRegistry`: schemas and cred defs on chain. Every rev reg def and status list call returns `notSupported`, because revocation is KNR-2 (the Poseidon Merkle tree in `contracts/docs/v2/REVOCATION.md`)
- KNR-2 holder: a wrapped `AnonCredsHolderService`, `KanonAnonCredsProofFormatService` (adds `kanon_nonrev` and prefers live credentials when it selects) and `KanonRevocationSyncService`. Holders only read RPC
- Wrapped `AnonCredsVerifierService` (VER-001 and VER-002). After `verifyProof` succeeds it reads the latest block once and refuses a head more than 30 s old. At that block, on the rpc url that served it, every `did:kanon` cred def must be authorized on chain with its VDR active, every presented `schema_id` must be the cred def's schema on chain, and every revocable cred def must pass KNR-2 non-revocation. Rejects by default. `authorizationCheck: 'warn'` only logs a failed VER-001 or VER-002 check and logs a warning at start (tests only)
- Holder issuer warning: `agent.modules.kanon.getIssuerStanding(...)`, plus `getOfferIssuerStanding(exchangeId)` and a `KanonIssuerNotAllowed` event when the chain says a `did:kanon` issuer may not issue now. A chain that cannot be read gives `status: 'unknown'` and no event. It never blocks an offer or changes verification
- `KanonModule` config is `{ chainId, rpcUrls, resolverRegistryAddress, vdr, privateKey? }`. No key means read-only mode. One key is one org and one DID, and only the root agent context writes through the DID registrar and AnonCreds registry (a tenant context gets `notRootContext`, `KanonClientService.writer()` itself is not guarded). `rpcUrls` must be `https`, or `http` to localhost, unless `allowInsecureRpc: true`

v2 removed Mode A (`AnonCredsStatusRegistry`, `kanonCredId`), Mode B (Groth16), the issuance tracker, the `buildKanon*` helpers, user DIDs and the v1 ids.

## What differs between credo-5 and credo-6

Only the credo-ts-version-specific API translations:

| File | Difference |
|---|---|
| `src/dids/KanonDidRegistrar.ts` | `agentContext.wallet.createKey({ keyType: Ed25519 })` in 0.5, `Kms.KeyManagementApi.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })` plus `keys: [{ kmsKeyId, didDocumentRelativeKeyId }]` on the `DidRecord` in 0.6 (KMS migration). Both refuse `did-communication` and `IndyAgent` services at create and update, because the chain does not hold `recipientKeys` |
| `src/dids/KanonDidResolver.ts` | `toCredoDidDocument`, also used by the registrar. 0.5 builds `service` entries itself: `DidDocumentService` for most types, `DidCommV1Service` or `IndyAgentService` with empty `recipientKeys` for DIDComm v1 types, since Credo 0.5 validates and reads `recipientKeys` on those. 0.6 refuses even an empty `recipientKeys`, so it leaves DIDComm v1 services out |
| `src/ledger/KanonClientService.ts` | The root context check uses `contextCorrelationId === 'default'` in 0.5, which has no `isRootAgentContext` |
| `src/KanonModule.ts` | 0.5 starts the revocation sync in `initialize`, when the wallet is already open. Credo 0.6 runs every `initialize` before `AskarModule` opens the store, so 0.6 starts the sync in `onInitializeContext` of the root context, and `AskarModule` must be registered before `KanonModule`. A test in the 0.6 `tests/refusal.test.ts` checks the order |
| `src/anoncreds/formats/KanonAnonCredsProofFormatService.ts` | Extends `AnonCredsProofFormatService` with the `ProofFormat*` types, `Attachment`, `PresentationProblemReportReason`, `V2PresentationProblemReportMessage`, `MessageHandlerRegistry`, `InboundMessageContext`, `ProofExchangeRecord`, `ProofState` and `ProofsModuleConfig` from `@credo-ts/core` in 0.5, `AnonCredsDidCommProofFormatService` with the `DidCommProofFormat*` types, `DidCommAttachment`, `DidCommPresentationProblemReportReason`, `DidCommPresentationV2ProblemReportMessage`, `DidCommMessageHandlerRegistry`, `DidCommInboundMessageContext`, `DidCommProofExchangeRecord`, `DidCommProofState` and `DidCommProofsModuleConfig` from `@credo-ts/didcomm` in 0.6 |
| `src/anoncreds/services/KanonWrappedAnonCredsHolderService.ts` | 0.6 also forwards `generateNonce`, which the 0.6 `AnonCredsHolderService` has |
| `src/standing/KanonIssuerStandingService.ts`, `tests/standing.test.ts` | The offer hook uses `CredentialsApi`, `CredentialRepository` and `CredentialStateChanged` from `@credo-ts/core` in 0.5, and the `DidComm*` versions from `@credo-ts/didcomm` in 0.6 |
| `src/revocation/records.ts`, `src/standing/records.ts` | Credo 0.5 does not export `GenericRecordsApi` and `GenericRecord` from its index, so they are imported from `@credo-ts/core/build/modules/generic-records` |
| `package.json`, tests | credo-5 builds with `tsc` and tests with jest, credo-6 builds with tsdown and tests with vitest (Credo 0.6 ships ESM only). A few tests differ for that, for example `jest.mock` in `tests/poseidon.test.ts` |

Every other source file is byte-identical between the two builds. Updates that aren't credo-version-specific land in both packages.

## Usage

Identical for both, see [`packages/credo-6/README.md`](./packages/credo-6/README.md):

```ts
import { AnonCredsModule } from '@credo-ts/anoncreds'
import { Agent, DidsModule } from '@credo-ts/core'
import { KanonAnonCredsRegistry, KanonDidRegistrar, KanonDidResolver, KanonModule } from '@veridid/kanon'

const agent = new Agent({
  config: { /* ... */ },
  dependencies: agentDependencies,
  modules: {
    anoncreds: new AnonCredsModule({ anoncreds, registries: [new KanonAnonCredsRegistry()] }),
    dids: new DidsModule({ registrars: [new KanonDidRegistrar()], resolvers: [new KanonDidResolver()] }),
    kanon: new KanonModule({
      chainId: 1947,
      rpcUrls: [process.env.KANON_RPC_URL!],
      resolverRegistryAddress: process.env.KANON_RESOLVER_REGISTRY!,
      vdr: 'wyedu',
      privateKey: process.env.KANON_PRIVATE_KEY, // optional, read-only without it
    }),
  },
})

const { didState } = await agent.dids.create({ method: 'kanon' }) // did:kanon:wyedu:org:<org uuid>
await agent.modules.anoncreds.registerSchema({
  schema: { issuerId: didState.did!, name: 'Diploma', version: '1.0', attrNames: ['name', 'degree'] },
  options: {},
})
```

## Build

```bash
# credo-5 build (tsc) and tests (jest)
cd packages/credo-5
pnpm install
pnpm run build
pnpm test

# credo-6 build (tsdown) and tests (vitest)
cd packages/credo-6
pnpm install
pnpm run build
pnpm test
```

## Related repos

- Contracts: [`contracts`](https://github.com/didkanon/contracts)
- TypeScript SDK: [`sdk`](https://github.com/didkanon/sdk), published as `@veridid/kanon-sdk`
- ACA-Py plugin: [`aca-py-did-kanon`](https://github.com/didkanon/aca-py-did-kanon)

## License

Apache-2.0. See `LICENSE`.

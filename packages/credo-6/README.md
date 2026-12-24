<h1 align="center"><b>@veridid/kanon</b></h1>
<p align="center">
  <a href="https://www.typescriptlang.org/"><img alt="typescript" src="https://img.shields.io/badge/%3C%2F%3E-TypeScript-%230074c1.svg"/></a>
  <a href="https://www.npmjs.com/package/@veridid/kanon"><img alt="npm version" src="https://img.shields.io/npm/v/@veridid/kanon"/></a>
  <a href="https://www.npmjs.com/package/@veridid/kanon-sdk"><img alt="sdk version" src="https://img.shields.io/npm/v/@veridid/kanon-sdk?label=sdk"/></a>
</p>

Credo plugin for the Kanon v2 AnonCreds VDR: one private Besu chain hosting many VDRs. It drops into a Credo agent without changes to `@credo-ts/anoncreds` or `anoncreds-rs`, and follows `contracts/docs/v2/CLIENT-SPEC.md`.

> **Credo-ts 0.6.x and 0.7.x build.** This package (`2.x`) targets `@credo-ts/core ^0.6.1 || ^0.7.0` and its KMS API. For Credo-ts 0.5.x use `@veridid/kanon@^0.5`.

What's inside:

- `KanonDidRegistrar` and `KanonDidResolver` for `did:kanon:<vdr>:org:<uuid>`. A new DID is `PENDING` until VDR governance approves it (unless the VDR turned `didApprovalRequired` off), and `didRegistrationMetadata.didStatus` says which. `agent.dids.update({ did, didDocument })` rotates the key: a new Ed25519 key replaces `#key-1` through `updateDid`, the services come from `didDocument.service` (pass the resolved document to keep them), keys in `didDocument` are ignored, and the contract allows it while the DID is `PENDING` or `APPROVED`. An `alsoKnownAs` in `didDocument` is refused with `unsupportedAlsoKnownAs`, also when it is the resolved list or empty. Leave it out and the list on chain stays as it is. This package only reads it, write it with the sdk `setAlsoKnownAs`. Deactivate always fails with "not supported, DID status is changed by VDR governance". The resolver returns any DID whatever its status, with `kanon: { vdr, vdrActive, didStatus, orgStatus }` in the metadata, and shows `alsoKnownAs` when the list on chain is not empty. A link to another DID counts only when that DID's document names this one too, so resolve both before you treat them as the same organization.
- `KanonAnonCredsRegistry`: schemas and cred defs. Ids are `<ownerDid>/anoncreds/v0/<SCHEMA|CLAIM_DEF|REV_REG_DEF>/<uuid>`. Cred defs are always non-revocable AnonCreds (no `value.revocation`). The rev reg def and status list methods fail with "not supported, did:kanon uses KANON_NONREV_V2".
- KNR-2 revocation (`contracts/docs/v2/REVOCATION.md`): a wrapped `AnonCredsHolderService`, `KanonAnonCredsProofFormatService` and `KanonRevocationSyncService`. The holder only reads RPC.
- A wrapped `AnonCredsVerifierService`. After the AnonCreds proof check passes it reads the latest block once and refuses a head more than 30 s old. Then, at that block and on the rpc url that served it, it runs VER-001 (every `did:kanon` cred def authorized, including its issuer DID, its VDR active, and every presented `schema_id` the cred def's schema on chain) and VER-002 (KNR-2 non-revocation for every revocable `did:kanon` cred def, whatever the request asked). Never cached. Rejects by default.

v2 removed Mode A (`AnonCredsStatusRegistry`, `kanonCredId`), v1 Mode B, the issuance tracker, native `CL_ACCUM` rev reg defs and status lists, user DIDs and the v1 ids.

## Install

```sh
pnpm add @veridid/kanon@beta ethers
```

> v2 is a beta on npm. The old `@ajna-inc/*` packages are v1.

Peer dependencies: `@credo-ts/core`, `@credo-ts/anoncreds` and `@credo-ts/didcomm` at `^0.6.1 || ^0.7.0`, and `@hyperledger/anoncreds-shared` at `^0.3.4` for Credo 0.6 or `^0.4.0` for 0.7. The host agent installs them. Holders that prove KNR-2 in Node also need `snarkjs` and `circomlibjs` (optional dependencies of the sdk). Verifiers that check revocable `did:kanon` credentials need `circomlibjs` too, or `revocation.poseidon`, otherwise VER-002 rejects them as `kanon_rev_invalid`.

## Usage

```ts
// load the native bindings before Credo, see the note below
import { anoncreds } from '@hyperledger/anoncreds-nodejs'
import { askar } from '@openwallet-foundation/askar-nodejs'

import { AnonCredsModule } from '@credo-ts/anoncreds'
import { AskarModule } from '@credo-ts/askar'
import { Agent, DidsModule } from '@credo-ts/core'
import { agentDependencies } from '@credo-ts/node'
import { KanonAnonCredsRegistry, KanonDidRegistrar, KanonDidResolver, KanonModule } from '@veridid/kanon'

const agent = new Agent({
  config: {},
  dependencies: agentDependencies,
  modules: {
    askar: new AskarModule({ askar, store: { id: 'issuer', key: process.env.STORE_KEY! } }),
    anoncreds: new AnonCredsModule({ anoncreds, registries: [new KanonAnonCredsRegistry()] }),
    dids: new DidsModule({ registrars: [new KanonDidRegistrar()], resolvers: [new KanonDidResolver()] }),
    kanon: new KanonModule({
      chainId: 1947,
      rpcUrls: ['https://rpc-a.example', 'https://rpc-b.example'],
      resolverRegistryAddress: '0x...',
      vdr: 'wyedu',
      privateKey: process.env.KANON_PRIVATE_KEY, // leave out for read-only mode
    }),
  },
})
await agent.initialize()

// The org must already be registered by a VDR governance proposal, with this key as a member.
const { didState } = await agent.dids.create({ method: 'kanon' })
const issuerId = didState.did! // did:kanon:wyedu:org:<org uuid>

const { schemaState } = await agent.modules.anoncreds.registerSchema({
  schema: { issuerId, name: 'Diploma', version: '1.0', attrNames: ['name', 'degree'] },
  options: {},
})

// Governance approves the DID (setDidStatus PENDING to APPROVED) before the org can register cred defs.
const { credentialDefinitionState, registrationMetadata } = await agent.modules.anoncreds.registerCredentialDefinition({
  credentialDefinition: { issuerId, schemaId: schemaState.schemaId!, tag: 'default' },
  options: { supportRevocation: false, kanonRevocable: true },
})
// registrationMetadata.revocationRegistryDefinitionId is the KNR-2 registry the cred def points to.
```

`supportRevocation: true` is refused. Revocable cred defs take at most 16 schema attributes.

### KNR-2 revocation

Issuer (tests only in Credo, production issuers are ACA-Py): read the holder commitment from `credentialRequest.entropy`, compute the leaf with the sdk `issuerLeaf` from the issued `values[*].encoded`, and insert it with the sdk `KanonRevocationIssuer`. Revoke by leaf index with `KanonRevocationIssuer.revoke`, which works in any org, DID or cred def status and while the contracts are paused.

Holder: register the proof format and give the module a prover.

```ts
import { DidCommProofV2Protocol, DidCommProofsModule } from '@credo-ts/didcomm'
import { KanonAnonCredsProofFormatService, KanonModule } from '@veridid/kanon'

new DidCommProofsModule({ proofProtocols: [new DidCommProofV2Protocol({ proofFormats: [new KanonAnonCredsProofFormatService()] })] })
new KanonModule({ ...connection, revocation: { artifactBaseUrl: 'https://artifacts.example/kanon/v2' } })
```

- For a revocable `did:kanon` cred def the credential request carries `entropy = "kanon:hc1:<hex64 commitment>"`. The commitment, blind and request nonce are kept in a `GenericRecord`, so they are part of wallet export.
- `agent.modules.kanon.revocationStatus(credentialId)` is `activating`, `active`, `revoked` or `failed` (no leaf after 1 hour), with `issuedAt` and `revokedAt` from the chain in unix seconds. The module syncs on start, every `syncIntervalMs` (default 10 minutes) and before every proof. `agent.modules.kanon.syncRevocation()` syncs on demand, every credential with a leaf when no id is given. A sync that fails keeps the stored state and returns `syncError: { code, message }`, where `staleHead` means the Kanon RPC is behind.
- Only a credential that never got a leaf is final. A `failed` one keeps scanning and goes `active` when its leaf is mined late. Activation skips a logged index whose slot is empty or holds another leaf while the real one exists, and every sync reads the dates again, so a forged log or one wrong RPC answer cannot brick it. A revoked credential is kept and still synced, because it can answer a request about a past date. Deleting the credential deletes its KNR-2 record.
- `agent.modules.kanon.getIssuerStanding(credDefIdOrCredentialId)` reads whether the issuer may issue right now: `{ status, allowedToIssue, reasons, orgStatus, canIssue, didStatus, credDefStatus, vdrActive, schemaStatus, schemaOwnerOrgStatus }`, or null for a cred def that is not `did:kanon`. `status` is `allowed` only for an `APPROVED` org with `canIssue`, an `APPROVED` DID and cred def, an active VDR and a cred def VER-001 authorizes. It is `unknown` when the chain could not be read and nothing read rules the issuer out. `allowedToIssue` is `status === 'allowed'`. When a `did:kanon` offer arrives, the module checks the issuer and stores the standing in its own generic record (never on the exchange record, which auto accept rewrites), readable with `agent.modules.kanon.getOfferIssuerStanding(credentialExchangeRecordId)`, which reads a stored `unknown` again. Only `notAllowed` emits `KanonIssuerNotAllowed`. It only warns: the offer can still be accepted, and VER-001 keeps trusting a `SUSPENDED` issuer's past credentials.
- One presentation can prove credentials whose trees are on different circuits or VDRs. Each entry gets the prover for its own tree.
- Proof requests need `requested_attributes.kanon_nonrev = { name: "kanon_nonrev" }` with no restrictions, which asks about now. `KanonAnonCredsProofFormatService.createRequest` and `acceptProposal` add it, and so does `agent.modules.kanon.prepareProofRequest(request)`. Every AnonCreds request this format service sends has it, so a stock wallet fails auto-selection even when no `did:kanon` credential is asked for. Auto-selection hides it and the holder fills it with the proof. `getCredentialsForRequest` and auto-selection read each match's stored KNR-2 state: `revoked` is set, live credentials come first, and revoked ones are left out unless `filterByNonRevocationRequirements` is false. When every match is revoked, auto-selection fails with `credential_revoked`. Only the `anoncreds` proof format can carry it.
- `agent.modules.kanon.prepareProofRequest(request, { asOf: 1780272000n })` asks whether the credential was not revoked at that past moment (unix seconds). The name becomes `kanon_nonrev_at:1780272000`. A revoked credential can prove a moment between its issue and revoke dates, and selection goes by those dates. VER-002 reads the moment from the saved request. Issuer trust is still checked as of today. A dated request is never accepted automatically, whatever the agent setting. The person has to see who asks about which moment.
- The holder refuses a dated request with `not_issued_yet`, `credential_revoked` or `as_of_in_future` (the moment is not before the block it synced at).
- A past `non_revoked` is not a way to ask about a date. `createRequest` and `acceptProposal` refuse it for items restricted to a `did:kanon` id, and VER-002 fails with `kanon_rev_past_date` for items answered by one. A holder refuses it only on a dated request, when `non_revoked` ends more than 60 s before that moment. On a request for now it cannot tell a past interval from a message that arrived late, so there the verifier's check decides.
- A holder may share a revoked credential on a request for now, only when the person chose to: pass `shareRevoked: [credentialId]` next to the selected `attributes` and `predicates` in `proofFormats.anoncreds`. The presentation then says that the credential is revoked, and verification fails with `kanon_revoked`, also when `authorizationCheck` is `warn`. Nothing sets `shareRevoked` by default, and a dated request ignores it.
- A request with `kanon_nonrev` in any other shape is refused on arrival with a problem report, and no exchange is kept.
- When the holder hits `credential_revoked`, `not_issued_yet` or `as_of_in_future`, in auto-selection or in the sync right before the proof, `acceptRequest` logs the reason as a warning and rethrows the `KanonRevocationError` with a `problemReport` attached: a `present-proof/2.0` problem report with code `abandoned` and a fixed text.
- On auto-accept over a connection, Credo sends that problem report to the verifier, so the verifier sees a refusal instead of a timeout. A message handler middleware that `KanonModule` registers moves the holder's exchange to `abandoned`, with the reason in `errorMessage`. A connectionless request gets no answer, so its verifier still times out. An app that calls `acceptRequest` itself gets the error, nothing is sent and the exchange stays `request-received`.
- The report does not name the credential, but it tells the verifier that the holder has a credential for the request and that it is revoked, or was not live at the requested moment. A holder with no match sends nothing. The refusal comes from the holder's own KNR-2 state: auto-selection reads the stored state with no chain read, so a state read wrong refuses a live credential until a sync reads it again.
- A request without the referent gets a CL-only presentation, which a Kanon verifier rejects and a stock verifier accepts.

## Configuration

| Option | Notes |
|---|---|
| `chainId` | Checked against `eth_chainId` of every rpc url. |
| `rpcUrls` | Tried in order, the next one is used when one is down. `https`, or plain `http` to `localhost`, `127.0.0.1` or `[::1]` only, because the RPC is the trust root for VER-001 and VER-002. Errors and logs show only scheme, host and port of a url. |
| `allowInsecureRpc` | Optional. `true` allows plain `http` to any host, for a private network such as an in-cluster node. |
| `resolverRegistryAddress` | The only address you configure. Registry addresses always come from `infoOf(vdr)`, cached for at most 60 seconds. Address books and registry addresses are refused. |
| `vdr` | Where writes go. Reads work for any VDR named in an id. |
| `privateKey` | Optional. Without it the module is read-only and every write fails with `noSigner`. One key is one org and one DID, so a district and its schools share it. |
| `orgUuid` | Optional. Defaults to the org the key is a member of in `vdr`. |
| `authorizationCheck` | `reject` (default) or `warn`. `warn` only logs a failed VER-001 or VER-002 check, except `kanon_revoked`, which always fails. The module logs a warning at start. Use it in tests only. |
| `revocation.prover` | A `KanonProver`. A `SnarkjsKanonProver` must carry the sdk's pinned circuit for the tree's on-chain `VKEY_HASH`. React Native needs a native prover here, and `revocation.poseidon`. Import `SnarkjsKanonProver`, `pinnedCircuit` and `nodeFileLoader` from `@veridid/kanon`: the sdk ships separate ESM and CommonJS builds, and a prover built from the other one counts as a custom prover. Any other prover needs `proofVerifier`, and its output must match the inputs and verify against the pinned vkey or it is not sent. |
| `revocation.proofVerifier` | `({ vkey, publicSignals, proof }) => Promise<boolean>`, required with a custom `prover`. With snarkjs: `groth16.verify(JSON.parse(vkey), [...publicSignals], toSnarkjsProof(proof))`. On React Native pass the native verifier. |
| `revocation.artifactBaseUrl` | Instead of `prover`: an `https` url (plain `http` only for localhost). The zkey and wasm are fetched on first proof and checked against the sha256 values the sdk pins for the on-chain `VKEY_HASH`. A `manifest.json` on the host is ignored. A body over 64 MiB is refused. Every proof is verified locally with the pinned vkey before it is sent. |
| `revocation.syncIntervalMs` | Background registry sync, default 600000. `0` turns the timer off. |
| `revocation.poseidon` | A `KanonPoseidon` (build one from any Poseidon hash with `kanonPoseidonFrom(hash)`) or an async loader of one, used by holders and verifiers instead of circomlibjs. Checked against the Kanon vectors before first use, a mismatch fails with `poseidonMismatch`. circomlibjs needs WebAssembly, so React Native (Hermes) must set it. |

Failures keep the sdk error code at the start of the reason, for example `governedSchema: ...`, `issuerMismatch: ...`, `notOrgMember: ...` or `noSigner: ...`. Governed schemas are registered by a VDR governance proposal, not through this plugin.

## Things to know

- Only the root agent context writes through the DID registrar and the AnonCreds registry. DID create and update, `registerSchema` and `registerCredentialDefinition` from a tenant context fail with `notRootContext`, because every tenant would sign with the same `privateKey` and so the same org. `KanonClientService.writer()` has no context check, so code that resolves it directly is not covered. Reads and verification work in any context.
- Load `@hyperledger/anoncreds-nodejs` and `@openwallet-foundation/askar-nodejs` before anything imports Credo. They register themselves into the CommonJS `*-shared` packages, and ESM importers only see the exports as they were when first imported.
- Register `AskarModule` before `KanonModule`, as in the usage example. Credo calls each module's `onInitializeContext` in registration order, and `KanonModule` starts the first revocation sync in that hook, so the store must already be open.
- DIDComm v1 services (`did-communication`, `IndyAgent`) are refused at create and update because the chain does not store `recipientKeys`. Use `DIDCommMessaging`. Credo 0.6 refuses a v1 service without keys, so the resolver leaves out v1 services that other clients wrote, and an update from such a resolved document drops them.
- The resolver and the registry turn off Credo caching and local records. Status and authorization live in the metadata and must come from the chain.
- A verifier without this module does no revocation check on `did:kanon` credentials (REVOCATION.md section 8).

## Tests

```sh
pnpm test
```

Runs the unit tests (vitest). The integration test runs too when `KANON_V2_DEPLOYMENT` is set and the dev circuit build exists in `../../../contracts/build/circom/v2` (`contracts/circom/v2/build.sh`). It needs a hardhat node with the v2 contracts, and drives VDR governance through the helpers in `sdk/test/v2/governance.ts`:

```sh
# in ../../../contracts (add localhost: { url: process.env.KANON_LOCAL_RPC_URL } to hardhat.config.ts for a port other than 8545)
npx hardhat node --port 8545 &
npx hardhat run scripts/v2/deploy-local.ts --network localhost

# here
KANON_V2_DEPLOYMENT=../../../contracts/deployments/v2/31337.json KANON_V2_RPC_URL=http://127.0.0.1:8545 pnpm test
```

The integration test runs an issuer, two holders and a verifier as in-process Askar agents with real `anoncreds-rs` and the dev zkey: PENDING DID and governance approval, KNR-2 cred defs, issue, activate, prove and verify through the proof format service, the binding attacks, one presentation over trees on two circuits, a proof started from a holder proposal, a stale root after grace, requests about a past date from a live and a revoked credential, a revoked credential shared on purpose, the opt-in checks, the DID and org VER-001 layers, revoke while suspended, and a provider spy that shows holders send no transaction.

## License

Apache-2.0.

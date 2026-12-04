// Copy of sdk/test/v2/governance.ts. The sdk package is ESM, so this CommonJS package cannot import it.
import { type BytesLike, type JsonRpcProvider, type Signer, Contract, Interface, id, toQuantity } from "ethers";

const GOVERNOR_ABI = [
  "function hashProposal(address[] targets, uint256[] values, bytes[] calldatas, bytes32 descriptionHash) view returns (uint256)",
  "function propose(address[] targets, uint256[] values, bytes[] calldatas, string description) returns (uint256)",
  "function proposalSnapshot(uint256 proposalId) view returns (uint256)",
  "function proposalDeadline(uint256 proposalId) view returns (uint256)",
  "function castVote(uint256 proposalId, uint8 support) returns (uint256)",
  "function queue(address[] targets, uint256[] values, bytes[] calldatas, bytes32 descriptionHash) returns (uint256)",
  "function execute(address[] targets, uint256[] values, bytes[] calldatas, bytes32 descriptionHash) payable returns (uint256)",
  "function timelock() view returns (address)",
];
const TIMELOCK_ABI = ["function getMinDelay() view returns (uint256)"];
const RESOLVER_ABI = ["function infoOf(string name) view returns (address)"];
const INFO_ABI = [
  "function registries() view returns ((address orgRegistry, address didRegistry, address schemaRegistry, address credDefRegistry, address revocationRegistry))",
  "function governance() view returns ((address governor, address timelock, address membership))",
  "function governanceOrgId() view returns (bytes16)",
];

export const ORG_IFACE = new Interface([
  "function registerOrg(bytes16 orgId, address admin, string name, (bool canRegisterDid, bool canCreateOwnSchemas, bool canIssue) caps, uint8 status)",
  "function setOrgStatus(bytes16 orgId, uint8 to)",
  "function setCapabilities(bytes16 orgId, (bool canRegisterDid, bool canCreateOwnSchemas, bool canIssue) caps)",
]);
export const SCHEMA_IFACE = new Interface([
  "function registerGovernedSchema(bytes16 schemaId, string name, string version, string[] attrNames)",
  "function setGrant(bytes16 ownerOrgId, bytes16 schemaId, bytes16 granteeOrgId, uint8 to)",
]);

export const DID_IFACE = new Interface([
  "function setDidStatus(bytes16 orgId, uint8 to)",
  "function setDidApprovalRequired(bool required)",
]);
export const CREDDEF_IFACE = new Interface(["function setCredDefStatus(bytes16 issuerOrgId, bytes16 credDefId, uint8 to)"]);

// KanonGovernor.MIN_FOR_VOTES: a proposal needs at least 2 FOR votes whatever the quorum fraction
export const MIN_FOR_VOTES = 2;

export const STATUS = { PENDING: 1, APPROVED: 2, SUSPENDED: 3, REVOKED: 4, ARCHIVED: 5 } as const;

export interface OrgCaps {
  canRegisterDid: boolean;
  canCreateOwnSchemas: boolean;
  canIssue: boolean;
}

export interface GovernanceCall {
  target: string;
  data: string;
}

export interface VdrGovernance {
  provider: JsonRpcProvider;
  governor: string;
  voters: Signer[];
  orgRegistry: string;
  didRegistry: string;
  schemaRegistry: string;
  credDefRegistry: string;
  revocationRegistry: string;
  governanceOrgUuid: string;
}

export function b16(uuid: string): string {
  return `0x${uuid.replace(/-/g, "")}`;
}

function uuidFromB16(hex: string): string {
  const h = hex.slice(2).toLowerCase();
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

async function mineUntilAfter(provider: JsonRpcProvider, block: bigint): Promise<void> {
  const current = BigInt(await provider.getBlockNumber());
  if (current <= block) await provider.send("hardhat_mine", [toQuantity(block - current + 1n)]);
}

export async function increaseTime(provider: JsonRpcProvider, seconds: number | bigint): Promise<void> {
  await provider.send("evm_increaseTime", [toQuantity(BigInt(seconds))]);
  await provider.send("evm_mine", []);
}

// Port of proposeAndExecute in contracts/scripts/v2/lib.ts for plain ethers. Local and dev chains only.
export async function proposeAndExecute(
  provider: JsonRpcProvider,
  governorAddress: string,
  targets: string[],
  values: bigint[],
  calldatas: BytesLike[],
  description: string,
  voters: Signer[],
): Promise<bigint> {
  const distinct = new Set(await Promise.all(voters.map((v) => v.getAddress())));
  if (distinct.size < MIN_FOR_VOTES) throw new Error(`proposeAndExecute needs at least ${MIN_FOR_VOTES} distinct voters`);
  const governor = new Contract(governorAddress, GOVERNOR_ABI, provider);
  const descriptionHash = id(description);
  const proposalId = BigInt(await governor.hashProposal(targets, values, calldatas, descriptionHash));

  await (await (governor.connect(voters[0]) as Contract).propose(targets, values, calldatas, description)).wait();
  await mineUntilAfter(provider, BigInt(await governor.proposalSnapshot(proposalId)));
  for (const voter of voters) {
    await (await (governor.connect(voter) as Contract).castVote(proposalId, 1)).wait();
  }
  await mineUntilAfter(provider, BigInt(await governor.proposalDeadline(proposalId)));

  const runner = governor.connect(voters[0]) as Contract;
  await (await runner.queue(targets, values, calldatas, descriptionHash)).wait();
  const timelock = new Contract(String(await governor.timelock()), TIMELOCK_ABI, provider);
  await increaseTime(provider, BigInt(await timelock.getMinDelay()) + 1n);
  await (await runner.execute(targets, values, calldatas, descriptionHash)).wait();
  return proposalId;
}

export async function vdrGovernance(
  provider: JsonRpcProvider,
  resolverRegistry: string,
  vdr: string,
  voters: Signer[],
): Promise<VdrGovernance> {
  const infoAddress = String(await new Contract(resolverRegistry, RESOLVER_ABI, provider).infoOf(vdr));
  const info = new Contract(infoAddress, INFO_ABI, provider);
  const [registries, governance, governanceOrgId] = await Promise.all([
    info.registries(),
    info.governance(),
    info.governanceOrgId(),
  ]);
  return {
    provider,
    governor: String(governance.governor),
    voters,
    orgRegistry: String(registries.orgRegistry),
    didRegistry: String(registries.didRegistry),
    schemaRegistry: String(registries.schemaRegistry),
    credDefRegistry: String(registries.credDefRegistry),
    revocationRegistry: String(registries.revocationRegistry),
    governanceOrgUuid: uuidFromB16(String(governanceOrgId)),
  };
}

export async function govern(g: VdrGovernance, calls: GovernanceCall[], description: string): Promise<bigint> {
  return proposeAndExecute(
    g.provider,
    g.governor,
    calls.map((c) => c.target),
    calls.map(() => 0n),
    calls.map((c) => c.data),
    description,
    g.voters,
  );
}

export function registerOrgCall(
  g: VdrGovernance,
  orgUuid: string,
  admin: string,
  name: string,
  caps: OrgCaps,
  status: number = STATUS.APPROVED,
): GovernanceCall {
  return { target: g.orgRegistry, data: ORG_IFACE.encodeFunctionData("registerOrg", [b16(orgUuid), admin, name, caps, status]) };
}

export function setOrgStatusCall(g: VdrGovernance, orgUuid: string, status: number): GovernanceCall {
  return { target: g.orgRegistry, data: ORG_IFACE.encodeFunctionData("setOrgStatus", [b16(orgUuid), status]) };
}

export function registerGovernedSchemaCall(
  g: VdrGovernance,
  schemaUuid: string,
  name: string,
  version: string,
  attrNames: string[],
): GovernanceCall {
  return {
    target: g.schemaRegistry,
    data: SCHEMA_IFACE.encodeFunctionData("registerGovernedSchema", [b16(schemaUuid), name, version, attrNames]),
  };
}

export function setGrantCall(
  g: VdrGovernance,
  ownerOrgUuid: string,
  schemaUuid: string,
  granteeOrgUuid: string,
  status: number,
): GovernanceCall {
  return {
    target: g.schemaRegistry,
    data: SCHEMA_IFACE.encodeFunctionData("setGrant", [b16(ownerOrgUuid), b16(schemaUuid), b16(granteeOrgUuid), status]),
  };
}

export function setDidStatusCall(g: VdrGovernance, orgUuid: string, status: number): GovernanceCall {
  return { target: g.didRegistry, data: DID_IFACE.encodeFunctionData("setDidStatus", [b16(orgUuid), status]) };
}

/** One call per DID, so one proposal approves many PENDING DIDs. */
export function approveDidCalls(g: VdrGovernance, orgUuids: string[]): GovernanceCall[] {
  return orgUuids.map((orgUuid) => setDidStatusCall(g, orgUuid, STATUS.APPROVED));
}

export function setDidApprovalRequiredCall(g: VdrGovernance, required: boolean): GovernanceCall {
  return { target: g.didRegistry, data: DID_IFACE.encodeFunctionData("setDidApprovalRequired", [required]) };
}

export function setCredDefStatusCall(g: VdrGovernance, issuerOrgUuid: string, credDefUuid: string, status: number): GovernanceCall {
  return {
    target: g.credDefRegistry,
    data: CREDDEF_IFACE.encodeFunctionData("setCredDefStatus", [b16(issuerOrgUuid), b16(credDefUuid), status]),
  };
}

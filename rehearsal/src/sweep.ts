// Q-Day Sweep: don't just read who controls each program, prove it.
//
// For every busy mainnet program in the census whose root of trust is an
// Ed25519 keypair or a Squads v4 multisig, this loads the program's real
// mainnet accounts into a local fork, switches Q-Day on (Ed25519 forgeable
// for on-curve keys, nothing else), and replaces the program's code through
// the real loader and, for multisigs, the real Squads v4 program: create the
// vault transaction, approve it with exactly `threshold` forged member
// signatures, wait out the time lock, execute. Then it calls the program and
// checks the attacker's marker comes back. Nothing is drained here, the code
// swap is the proof.
//
// Usage: NODE_USE_ENV_PROXY=1 node src/sweep.ts [--limit 150]

import { Keypair, PublicKey, SystemProgram, TransactionInstruction, TransactionMessage, ComputeBudgetProgram } from "@solana/web3.js";
import * as multisig from "@sqds/multisig";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Fork, loader, programDataAddress, snapshot, uploadBuffer, type Snap } from "./fork.ts";
import { getAccounts } from "./rpc.ts";

const SQUADS_V4 = new PublicKey("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf");
const PAYLOAD = readFileSync(fileURLToPath(new URL("../payload/target/deploy/qday_payload.so", import.meta.url)));
const CENSUS = new URL("../data/census.json", import.meta.url);
const args = process.argv.slice(2);
const LIMIT = Number(args[args.indexOf("--limit") + 1] || 150);

type Proof = { method: "keypair" | "squads-v4"; replaced: boolean; forged: number; steps: number; error?: string; slot: number; timeLockSec?: number };

function probe(f: Fork, program: PublicKey, payer: Keypair) {
  const r = f.send([new TransactionInstruction({ programId: program, data: Buffer.from([0x51]), keys: [] })], payer);
  return r.error?.startsWith("QDAY") ?? false;
}

/** Bytes the ProgramData account must grow by to hold the payload (tiny programs). */
function shortfall(f: Fork, program: PublicKey) {
  const pd = f.get(programDataAddress(program));
  const capacity = pd ? pd.data.length - 45 : 0;
  const need = PAYLOAD.length - capacity;
  return need > 0 ? Math.max(need, 10_240) : 0; // the loader grows programs by at least 10 KiB at a time
}

/** A web3.js Connection stand-in, backed by the fork, for the Squads SDK. */
function conn(f: Fork): any {
  const info = (pk: PublicKey) => {
    const a = f.get(pk);
    return a && (a.lamports > 0 || a.data.length) ? { ...a, rentEpoch: 0 } : null;
  };
  return {
    getAccountInfo: async (pk: PublicKey) => info(pk),
    getMultipleAccountsInfo: async (pks: PublicKey[]) => pks.map(info),
    getAccountInfoAndContext: async (pk: PublicKey) => ({ context: { slot: 0 }, value: info(pk) }),
  };
}

async function proveKeypair(program: PublicKey, authority: PublicKey, accounts: Snap[], slot: number): Promise<Proof> {
  const f = new Fork(true);
  f.load(accounts);
  const attacker = Keypair.generate();
  f.airdrop(attacker.publicKey, 10);
  const up = uploadBuffer(f, attacker, authority, PAYLOAD, true);
  if (!up.ok) return { method: "keypair", replaced: false, forged: 1, steps: 1, error: up.error, slot };
  const grow = shortfall(f, program);
  if (grow) f.send([loader.extend(programDataAddress(program), program, attacker.publicKey, grow)], attacker);
  const r = f.send([loader.upgrade(programDataAddress(program), program, up.buffer, attacker.publicKey, authority)], attacker, [], [authority]);
  if (!r.ok) return { method: "keypair", replaced: false, forged: 1, steps: 2, error: r.error, slot };
  f.warp();
  return { method: "keypair", replaced: probe(f, program, attacker), forged: 1, steps: 2, slot };
}

async function proveSquads(program: PublicKey, msPda: PublicKey, vault: PublicKey, accounts: Snap[], slot: number): Promise<Proof> {
  const f = new Fork(true);
  f.load(accounts);
  const attacker = Keypair.generate();
  f.airdrop(attacker.publicKey, 10);
  const c = conn(f);
  const ms = await multisig.accounts.Multisig.fromAccountAddress(c, msPda);
  const index = BigInt(ms.transactionIndex.toString()) + 1n;
  const can = (m: any, bit: number) => (m.permissions.mask & bit) !== 0 && PublicKey.isOnCurve(m.key.toBytes());
  const initiator = ms.members.find((m: any) => can(m, 1))?.key;
  const voters = ms.members.filter((m: any) => can(m, 2)).map((m: any) => m.key).slice(0, ms.threshold);
  const executor = ms.members.find((m: any) => can(m, 4))?.key;
  const base = { method: "squads-v4" as const, replaced: false, forged: 0, steps: 0, slot, timeLockSec: ms.timeLock };
  if (!initiator || !executor || voters.length < ms.threshold) return { ...base, error: "not enough on-curve members with the needed permissions" };

  // 1. stage the payload in a buffer the vault holds
  const up = uploadBuffer(f, attacker, attacker.publicKey, PAYLOAD, false);
  let r = f.send([loader.setAuthority(up.buffer, attacker.publicKey, vault)], attacker);
  if (!r.ok) return { ...base, steps: 1, error: r.error };
  // 2. the vault transaction: one loader Upgrade signed by the vault PDA
  const grow = shortfall(f, program);
  if (grow) {
    // The loader refuses Extend inside a CPI, so it has to happen at top level, before the vault transaction.
    const ext = f.send([loader.extend(programDataAddress(program), program, attacker.publicKey, grow)], attacker);
    if (!ext.ok) return { ...base, steps: 1, error: `could not grow the ${f.get(programDataAddress(program))!.data.length - 45}-byte program (${ext.error})` };
  }
  const inner = [loader.upgrade(programDataAddress(program), program, up.buffer, attacker.publicKey, vault)];
  const msg = new TransactionMessage({ payerKey: vault, recentBlockhash: f.inner.latestBlockhash(), instructions: inner });
  const vaultIndex = [0, 1, 2, 3, 4, 5, 6, 7].find((i) => multisig.getVaultPda({ multisigPda: msPda, index: i })[0].equals(vault)) ?? 0;
  r = f.send([multisig.instructions.vaultTransactionCreate({ multisigPda: msPda, transactionIndex: index, creator: initiator, rentPayer: attacker.publicKey, vaultIndex, ephemeralSigners: 0, transactionMessage: msg })], attacker, [], [initiator]);
  if (!r.ok) return { ...base, forged: 1, steps: 2, error: `vaultTransactionCreate: ${r.error}` };
  r = f.send([multisig.instructions.proposalCreate({ multisigPda: msPda, transactionIndex: index, creator: initiator, rentPayer: attacker.publicKey })], attacker, [], [initiator]);
  if (!r.ok) return { ...base, forged: 1, steps: 3, error: `proposalCreate: ${r.error}` };
  // 3. exactly `threshold` forged approvals
  for (const v of voters) {
    r = f.send([multisig.instructions.proposalApprove({ multisigPda: msPda, transactionIndex: index, member: v })], attacker, [], [v]);
    if (!r.ok) return { ...base, forged: 1 + voters.indexOf(v), steps: 4, error: `proposalApprove: ${r.error}` };
  }
  // 4. wait out the time lock, then execute
  if (ms.timeLock > 0) {
    const clk = f.inner.getClock();
    clk.unixTimestamp = clk.unixTimestamp + BigInt(ms.timeLock + 1);
    f.inner.setClock(clk);
  }
  const exec = await multisig.instructions.vaultTransactionExecute({ connection: c, multisigPda: msPda, transactionIndex: index, member: executor });
  r = f.send([ComputeBudgetProgram.setComputeUnitLimit({ units: 1_000_000 }), exec.instruction], attacker, [], [executor]);
  const forged = new Set([initiator, ...voters, executor].map((k) => k.toBase58())).size;
  if (!r.ok) return { ...base, forged, steps: 5, error: `vaultTransactionExecute: ${r.error}` };
  f.warp();
  return { ...base, forged, steps: 5 + voters.length, replaced: probe(f, program, attacker) };
}

async function main() {
  const census = JSON.parse(readFileSync(CENSUS, "utf8"));
  const targets = census.programs.filter((p: any) => p.ranked && (p.authority.kind === "keypair" || (p.authority.kind === "squads" && p.authority.version === 4))).slice(0, LIMIT);
  console.log(`Q-Day sweep: ${targets.length} programs (keypair or Squads v4 authority)\n`);
  // shared: the Squads v4 program itself (immutable) and its programdata
  const squadsShared = (await snapshot("squads-v4", [SQUADS_V4.toBase58(), programDataAddress(SQUADS_V4).toBase58()])).accounts;
  let done = 0, replaced = 0;
  for (const p of targets) {
    const program = new PublicKey(p.id);
    const keys = [p.id, programDataAddress(program).toBase58()];
    if (p.authority.kind === "squads") keys.push(p.authority.multisig, p.authority.vault);
    let proof: Proof;
    try {
      const accs = await getAccounts(keys);
      const slot = census.sample.lastSlot;
      const snaps: Snap[] = accs.flatMap((a, i) => (a ? [{ pubkey: keys[i], lamports: a.lamports, owner: a.owner, executable: a.executable, data: a.data.toString("base64") }] : []));
      proof = p.authority.kind === "keypair"
        ? await proveKeypair(program, new PublicKey(p.authority.key), snaps, slot)
        : await proveSquads(program, new PublicKey(p.authority.multisig), new PublicKey(p.authority.vault), [...squadsShared, ...snaps], slot);
    } catch (e) {
      proof = { method: p.authority.kind === "keypair" ? "keypair" : "squads-v4", replaced: false, forged: 0, steps: 0, error: (e as Error).message.split("\n")[0], slot: 0 };
    }
    p.forkProof = proof;
    done++;
    if (proof.replaced) replaced++;
    const label = (p.name ?? p.id).slice(0, 40).padEnd(40);
    console.log(`  ${proof.replaced ? "REPLACED" : "  failed"}  ${label} ${proof.method === "keypair" ? "1 forged key" : `${proof.forged} forged Squads members${proof.timeLockSec ? `, ${Math.round(proof.timeLockSec / 3600)}h lock waited out` : ""}`}${proof.error ? `  [${proof.error}]` : ""}`);
  }
  census.totals.forkProven = replaced;
  census.totals.forkTried = done;
  census.sweptAt = new Date().toISOString();
  writeFileSync(CENSUS, JSON.stringify(census, null, 1));
  console.log(`\n${replaced} of ${done} programs had their code replaced on the fork.`);
}

main().catch((e) => { console.error(e); process.exit(1); });

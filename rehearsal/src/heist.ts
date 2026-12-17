// Q-Day Rehearsal, Act by Act, on a copy of real mainnet state.
//
// Target: Blueshift's Winterwallet, the post-quantum (Winternitz) vault
// program that Keystub itself runs on. Its vaults are quantum-safe: moving
// funds needs a hash-based one-time signature. Its upgrade authority is a
// single Ed25519 key. This rehearsal shows what that means on Q-Day, and
// what changes when the same program's upgrade authority sits behind
// Keystub Authority (Falcon-512 + public delay) instead.
//
// Usage: NODE_USE_ENV_PROXY=1 node src/heist.ts [--refresh]

import { ComputeBudgetProgram, Keypair, PublicKey, TransactionInstruction } from "@solana/web3.js";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Fork, LOADER, loader, programDataAddress, snapshot, programAccounts, uploadBuffer, sol, type Snap } from "./fork.ts";
import { AUTHORITY_ID, AUTHORITY_SO, FalconOwner, bufferHash, guardAddress, ks, readGuard } from "./authority.ts";

const PROGRAM = new PublicKey("winter5vMwvf51xrSVPTxbAAD6qiSTmPeRTSizMCQCa");
const PAYLOAD = readFileSync(fileURLToPath(new URL("../payload/target/deploy/qday_payload.so", import.meta.url)));
const CU = ComputeBudgetProgram.setComputeUnitLimit({ units: 1_000_000 });
const DELAY = 9_000; // public delay before an approved upgrade can run (slots)

async function main() {
  const refresh = process.argv.includes("--refresh");
  const PROGRAMDATA = programDataAddress(PROGRAM);

  // ── mainnet snapshot ──
  let vaultKeys: string[];
  const cached = (() => { try { return JSON.parse(readFileSync(new URL("../data/fork-winterwallet.json", import.meta.url), "utf8")); } catch { return null; } })();
  if (cached && !refresh) vaultKeys = cached.accounts.filter((a: Snap) => a.owner === PROGRAM.toBase58()).map((a: Snap) => a.pubkey);
  else vaultKeys = await programAccounts(PROGRAM.toBase58(), 65);
  const pd0 = cached && !refresh ? null : (await snapshot("winterwallet-head", [PROGRAMDATA.toBase58()], true)).accounts[0];
  const authority = new PublicKey(Buffer.from((pd0 ?? cached.accounts.find((a: Snap) => a.pubkey === PROGRAMDATA.toBase58())).data, "base64").subarray(13, 45));
  const snap = await snapshot("winterwallet", [PROGRAM.toBase58(), PROGRAMDATA.toBase58(), authority.toBase58(), ...vaultKeys], refresh);
  const vaults = snap.accounts.filter((a) => a.owner === PROGRAM.toBase58()).map((a) => new PublicKey(a.pubkey));
  const vaultSol = snap.accounts.filter((a) => a.owner === PROGRAM.toBase58()).reduce((s, a) => s + a.lamports, 0);
  const pdData = Buffer.from(snap.accounts.find((a) => a.pubkey === PROGRAMDATA.toBase58())!.data, "base64");
  const originalElf = pdData.subarray(45);
  const elfHash = createHash("sha256").update(originalElf).digest("hex");

  console.log(`\nQ-DAY REHEARSAL  ·  Winterwallet (${PROGRAM.toBase58()})`);
  console.log(`Mainnet state at slot ${snap.slot}: ${vaults.length} live vaults holding ${sol(vaultSol)}.`);
  console.log(`Upgrade authority: ${authority.toBase58()} (${PublicKey.isOnCurve(authority.toBytes()) ? "a single Ed25519 keypair" : "a PDA"}).`);
  console.log(`Program binary sha256 ${elfHash.slice(0, 16)}…, ${originalElf.length} bytes.\n`);

  const attacker = Keypair.generate();
  const steps: any[] = [];
  const drainIx = (batch: PublicKey[]) =>
    new TransactionInstruction({ programId: PROGRAM, data: Buffer.alloc(0), keys: [{ pubkey: attacker.publicKey, isSigner: false, isWritable: true }, ...batch.map((v) => ({ pubkey: v, isSigner: false, isWritable: true }))] });
  const drainAll = (f: Fork) => {
    let last: any = { ok: true, cu: 0 };
    for (let i = 0; i < vaults.length; i += 20) {
      last = f.send([drainIx(vaults.slice(i, i + 20))], attacker);
      if (!last.ok) return last;
    }
    return last;
  };
  const vaultTotal = (f: Fork) => vaults.reduce((s, v) => s + f.lamports(v), 0);

  // ───────────── ACT 1: today ─────────────
  console.log("ACT 1  Today. Ed25519 holds.");
  const f1 = new Fork(false);
  f1.load(snap.accounts);
  f1.airdrop(attacker.publicKey, 10);
  const a1 = uploadBuffer(f1, attacker, authority, PAYLOAD, true);
  f1.record("1", "attacker", "Attacker tries to sign as the upgrade authority", "blocked", a1, "Without the private key the signature is rejected by the network.");
  steps.push(...f1.steps);

  // ───────────── ACT 2: Q-Day, program as deployed ─────────────
  console.log("\nACT 2  Q-Day. Any Ed25519 signature can be forged. The program as it is on mainnet today.");
  const f2 = new Fork(true);
  f2.load(snap.accounts);
  f2.airdrop(attacker.publicKey, 10);
  const before2 = vaultTotal(f2);
  f2.record("2", "attacker", "Attacker calls the vaults directly", "blocked", drainAll(f2), "The vaults' own Winternitz checks still hold: this part really is quantum-safe.");
  const up = uploadBuffer(f2, attacker, authority, PAYLOAD, true);
  f2.record("2", "attacker", `Attacker uploads a ${PAYLOAD.length}-byte payload, signing as the upgrade authority`, "pass", up);
  f2.record("2", "attacker", "Attacker replaces Winterwallet's code", "pass", f2.send([loader.upgrade(PROGRAMDATA, PROGRAM, up.buffer, attacker.publicKey, authority)], attacker, [], [authority]));
  f2.warp();
  const probe = f2.send([new TransactionInstruction({ programId: PROGRAM, data: Buffer.from([0x51]), keys: [] })], attacker);
  f2.record("2", "attacker", "The attacker's code now answers at Winterwallet's address", "pass", { ok: probe.error?.startsWith("QDAY") ?? false, error: probe.error, cu: probe.cu });
  const drained = drainAll(f2);
  const after2 = vaultTotal(f2);
  f2.record("2", "attacker", `Attacker empties all ${vaults.length} vaults`, "pass", drained, `${sol(before2 - after2)} moved to the attacker. No Winternitz signature was needed.`);
  steps.push(...f2.steps);

  // ───────────── ACT 3: same program, guarded by Keystub Authority ─────────────
  console.log("\nACT 3  The same program, with its upgrade authority moved behind Keystub Authority before Q-Day.");
  const f3 = new Fork(true);
  f3.load(snap.accounts);
  f3.inner.addProgram(AUTHORITY_ID.toBytes(), readFileSync(AUTHORITY_SO));
  f3.airdrop(attacker.publicKey, 10);
  f3.airdrop(authority, 1);
  const ownerSeed = createHash("sha512").update("keystub q-day rehearsal: demo owner seed (public, never use for funds)").digest("hex");
  const owner = new FalconOwner(ownerSeed);
  const guard = guardAddress(PROGRAM);
  const ownerFee = Keypair.generate();
  f3.airdrop(ownerFee.publicKey, 5);

  // The owner's own Ed25519 signature, before Q-Day. The fork stands in for it.
  const init = f3.send([ks.initGuard(authority, PROGRAM, DELAY, owner.pubkey())], authority);
  f3.record("3", "owner", "Before Q-Day: owner creates the guard with a Falcon-512 key from their seed phrase", "pass", init, `transaction ${init.size} bytes, ${init.cu.toLocaleString()} CU`);
  const arm = f3.send([CU, ks.arm(authority, PROGRAM, owner.signArm(guard, PROGRAM, DELAY))], ownerFee, [], [authority]);
  f3.record("3", "owner", "Owner proves the Falcon key and hands the upgrade authority to the guard", "pass", arm, `Falcon-512 verified onchain, ${arm.cu.toLocaleString()} CU. Upgrade authority is now ${guard.toBase58()}, an address with no private key.`);

  const before3 = vaultTotal(f3);
  // a buffer under the old authority, exactly as in Act 2, so the only thing that changed is who holds the program
  const up3 = uploadBuffer(f3, attacker, authority, PAYLOAD, true);
  f3.record("3", "attacker", "Q-Day. Attacker forges the old key and tries the same upgrade", "blocked", f3.send([loader.upgrade(PROGRAMDATA, PROGRAM, up3.buffer, attacker.publicKey, authority)], attacker, [], [authority]), "The old Ed25519 key no longer has any authority.");
  f3.record("3", "attacker", "Attacker tries to take the authority back with a forged signature", "blocked", f3.send([loader.setAuthority(PROGRAMDATA, authority, attacker.publicKey)], attacker, [], [authority]));
  // attacker makes a buffer the guard holds (allowed: no signature needed) and tries to use it
  const spoof = uploadBuffer(f3, attacker, attacker.publicKey, PAYLOAD, false);
  f3.send([loader.setAuthority(spoof.buffer, attacker.publicKey, guard)], attacker);
  f3.record("3", "attacker", "Attacker tries to sign the upgrade as the guard itself", "blocked", f3.send([loader.upgrade(PROGRAMDATA, PROGRAM, spoof.buffer, attacker.publicKey, guard)], attacker, [], [guard]), "Only the Keystub Authority program can sign for its guard, and only after a Falcon approval.");
  const attackerFalcon = new FalconOwner(createHash("sha512").update("attacker").digest("hex"));
  const g0 = readGuard(f3.get(guard)!.data);
  const bad = attackerFalcon.signUpgrade(guard, PROGRAM, g0.nonce, spoof.buffer, bufferHash(f3.get(spoof.buffer)!.data), attacker.publicKey);
  f3.record("3", "attacker", "Attacker approves their malicious buffer with their own Falcon key", "blocked", f3.send([CU, ks.propose(PROGRAM, spoof.buffer, attacker.publicKey, bad)], attacker), "Forging Ed25519 does not help against Falcon-512.");
  f3.record("3", "attacker", "Attacker tries to run an upgrade nobody approved", "blocked", f3.send([CU, ks.execute(PROGRAM, spoof.buffer, attacker.publicKey)], attacker));
  f3.record("3", "attacker", "Attacker tries to empty the vaults", "blocked", drainAll(f3), `Winterwallet's real code is still running. Vaults hold ${sol(vaultTotal(f3))}.`);

  // The owner can still ship real upgrades on Q-Day, with Falcon approval and a public delay.
  const fix = uploadBuffer(f3, ownerFee, ownerFee.publicKey, originalElf, false);
  f3.send([loader.write(fix.buffer, ownerFee.publicKey, 0, Buffer.from([originalElf[0] ^ 0xff]))], attacker, [], [ownerFee.publicKey]);
  f3.send([loader.setAuthority(fix.buffer, ownerFee.publicKey, guard)], ownerFee);
  const g1 = readGuard(f3.get(guard)!.data);
  const ownerSig = owner.signUpgrade(guard, PROGRAM, g1.nonce, fix.buffer, createHash("sha256").update(originalElf).digest(), ownerFee.publicKey);
  f3.record("3", "attacker", "Attacker secretly flips a byte in the owner's release buffer (forged signature)", "blocked", f3.send([CU, ks.propose(PROGRAM, fix.buffer, ownerFee.publicKey, ownerSig)], ownerFee), "The owner's Falcon approval covers the exact bytes they built; tampered bytes never match.");
  const clean = uploadBuffer(f3, ownerFee, ownerFee.publicKey, originalElf, false);
  f3.send([loader.setAuthority(clean.buffer, ownerFee.publicKey, guard)], ownerFee);
  const g2 = readGuard(f3.get(guard)!.data);
  const okSig = owner.signUpgrade(guard, PROGRAM, g2.nonce, clean.buffer, bufferHash(f3.get(clean.buffer)!.data), ownerFee.publicKey);
  const prop = f3.send([CU, ks.propose(PROGRAM, clean.buffer, ownerFee.publicKey, okSig)], ownerFee);
  f3.record("3", "owner", "Owner approves their real release with Falcon-512", "pass", prop, `Hash of ${originalElf.length.toLocaleString()} bytes checked onchain, ${prop.cu.toLocaleString()} CU. Public delay of ${DELAY.toLocaleString()} slots starts.`);
  f3.record("3", "anyone", "Anyone tries to run it early", "blocked", f3.send([CU, ks.execute(PROGRAM, clean.buffer, ownerFee.publicKey)], attacker));
  f3.warp(DELAY + 1);
  f3.record("3", "anyone", "After the delay, anyone runs the approved upgrade", "pass", f3.send([CU, ks.execute(PROGRAM, clean.buffer, ownerFee.publicKey)], attacker));
  f3.warp();
  const live = f3.get(PROGRAMDATA)!.data.subarray(45);
  const liveHash = createHash("sha256").update(live).digest("hex");
  f3.record("3", "owner", "Winterwallet now runs exactly the release the owner approved", "pass", { ok: liveHash === elfHash, error: liveHash === elfHash ? undefined : `sha256 ${liveHash}` }, `sha256 ${liveHash.slice(0, 16)}…, same as mainnet.`);
  f3.record("3", "attacker", "Attacker tries the vaults one last time", "blocked", drainAll(f3));
  const after3 = vaultTotal(f3);
  steps.push(...f3.steps);

  console.log(`\nResult  Act 2: attacker took ${sol(before2 - after2)} from ${vaults.length} quantum-safe vaults.`);
  console.log(`        Act 3: attacker took ${sol(before3 - after3)}. The owner shipped an upgrade on Q-Day.\n`);

  writeFileSync(new URL("../data/heist-winterwallet.json", import.meta.url), JSON.stringify({
    program: PROGRAM.toBase58(), name: "Winterwallet (Blueshift)", slot: snap.slot, authority: authority.toBase58(),
    vaults: vaults.length, vaultLamports: vaultSol, elfBytes: originalElf.length, elfSha256: elfHash,
    payloadBytes: PAYLOAD.length, delaySlots: DELAY, guard: guard.toBase58(),
    stolenUnguarded: before2 - after2, stolenGuarded: before3 - after3, steps,
  }, null, 1));
}

main().catch((e) => { console.error(e); process.exit(1); });

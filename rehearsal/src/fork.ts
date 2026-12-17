// A local copy of Solana mainnet state inside LiteSVM, where Q-Day can be switched on.
//
// Q-Day model: an attacker can produce a valid Ed25519 signature for any
// public key. On a fork that is exactly "signature verification off": every
// Ed25519 check passes for whoever asks. Everything else stays real: the
// loader, the programs' own code, account ownership, and any post-quantum
// signature checked inside a program (Falcon-512 here), which no amount of
// Ed25519 forging helps with.

import { LiteSVM } from "litesvm";
import { Account } from "litesvm/dist/internal.js";
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction, SYSVAR_CLOCK_PUBKEY, SYSVAR_RENT_PUBKEY } from "@solana/web3.js";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { rpc } from "./rpc.ts";

export const LOADER = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
const FORGED = Buffer.alloc(64, 0x51); // the "signature" a quantum attacker would make; never checked on Q-Day

export type Snap = { pubkey: string; lamports: number; owner: string; executable: boolean; data: string };

export type Actor = "attacker" | "owner" | "anyone";
export type Step = { act: string; actor: Actor; title: string; ok: boolean; expect: "pass" | "blocked"; error?: string; cu?: number; note?: string };

export class Fork {
  svm: LiteSVM;
  inner: any;
  steps: Step[] = [];
  qday: boolean;
  constructor(qday: boolean) {
    this.qday = qday;
    this.svm = new LiteSVM().withSigverify(!qday).withTransactionHistory(0n);
    this.inner = (this.svm as any).inner;
  }
  setQday(on: boolean) {
    this.qday = on;
    this.inner.setSigverify(!on);
  }
  load(snaps: Snap[]) {
    // programdata before program, so the loader can resolve the program
    const order = [...snaps].sort((a, b) => Number(a.executable) - Number(b.executable));
    for (const s of order) this.set(new PublicKey(s.pubkey), { lamports: s.lamports, owner: new PublicKey(s.owner), executable: s.executable, data: Buffer.from(s.data, "base64") });
  }
  set(pk: PublicKey, a: { lamports: number | bigint; owner: PublicKey; executable?: boolean; data?: Uint8Array }) {
    this.inner.setAccount(pk.toBytes(), new Account(BigInt(a.lamports), a.data ?? new Uint8Array(), a.owner.toBytes(), a.executable ?? false, 0n));
  }
  get(pk: PublicKey) {
    const a = this.inner.getAccount(pk.toBytes());
    if (!a) return null;
    return { lamports: Number(a.lamports()), owner: new PublicKey(a.owner()), data: Buffer.from(a.data()), executable: a.executable() };
  }
  lamports(pk: PublicKey) {
    return this.get(pk)?.lamports ?? 0;
  }
  airdrop(pk: PublicKey, sol: number) {
    this.inner.airdrop(pk.toBytes(), BigInt(Math.round(sol * 1e9)));
  }
  warp(slots = 1) {
    const c = this.inner.getClock();
    this.inner.warpToSlot(c.slot + BigInt(slots));
  }
  slot(): bigint {
    return this.inner.getClock().slot;
  }

  /** Send a legacy transaction. `forged` keys "sign" with a forged signature. */
  send(ixs: TransactionInstruction[], payer: Keypair | PublicKey, signers: Keypair[] = [], forged: PublicKey[] = []) {
    const tx = new Transaction();
    tx.add(...ixs);
    const payerKey = payer instanceof PublicKey ? payer : payer.publicKey;
    tx.feePayer = payerKey;
    tx.recentBlockhash = this.inner.latestBlockhash();
    const real = payer instanceof PublicKey ? signers : [payer, ...signers];
    if (real.length) tx.partialSign(...real);
    else tx.signatures = tx.compileMessage().accountKeys.slice(0, tx.compileMessage().header.numRequiredSignatures).map((publicKey) => ({ publicKey, signature: null }));
    const toForge = [...new Set([...(payer instanceof PublicKey ? [payer.toBase58()] : []), ...forged.map((k) => k.toBase58())])].map((k) => new PublicKey(k));
    // Faithful Q-Day: Shor recovers the secret behind an Ed25519 public key.
    // An off-curve address (a PDA) has no secret at all, so nothing can sign for it.
    const offCurve = toForge.find((k) => !PublicKey.isOnCurve(k.toBytes()));
    if (offCurve) return { ok: false, error: `${offCurve.toBase58().slice(0, 8)}… is off the Ed25519 curve: no private key exists to recover or forge`, logs: [], cu: 0, size: 0 };
    for (const f of toForge) tx.addSignature(f, FORGED);
    const raw = tx.serialize({ requireAllSignatures: false, verifySignatures: false });
    const res = this.inner.sendLegacyTransaction(raw);
    this.inner.expireBlockhash();
    const failed = typeof res.err === "function";
    const meta = failed ? res.meta() : res;
    const logs: string[] = meta.logs();
    let cu = 0;
    try { cu = Number(meta.computeUnitsConsumed()); } catch { /* */ }
    return { ok: !failed, error: failed ? describe(res, logs) : undefined, logs, cu, size: raw.length };
  }

  record(act: string, actor: Actor, title: string, expect: "pass" | "blocked", r: { ok: boolean; error?: string; cu?: number }, note?: string) {
    const step: Step = { act, actor, title, ok: r.ok, expect, error: r.error, cu: r.cu, note };
    this.steps.push(step);
    const tag = r.ok ? (actor === "attacker" ? "FALLS  " : "OK     ") : "BLOCKED";
    console.log(`    ${tag} ${title}${r.ok ? "" : `  (${r.error})`}${note ? `\n            ${note}` : ""}`);
    if ((expect === "pass") !== r.ok) throw new Error(`Unexpected result for "${title}": ${r.error ?? "succeeded"}\n${(r as any).logs?.join("\n") ?? ""}`);
    return r;
  }
}

function describe(res: any, logs: string[]): string {
  const custom = logs.map((l) => /custom program error: (0x[0-9a-f]+)/.exec(l)?.[1]).find(Boolean);
  if (custom) return KNOWN[parseInt(custom, 16)] ?? `custom error ${custom}`;
  const failedLine = [...logs].reverse().find((l) => / failed: /.test(l));
  if (failedLine) return failedLine.replace(/^Program \S+ failed: /, "");
  try {
    const e = res.err();
    if (typeof e === "number") return `transaction error ${e}`;
    return e?.constructor?.name ?? String(e);
  } catch {
    return "failed";
  }
}

// Keystub Authority error codes (0x4B53xxxx) and the payload marker.
const KNOWN: Record<number, string> = {
  0x51444159: "QDAY marker: attacker code is running",
  ...Object.fromEntries(
    ["InvalidAccount", "AlreadyInitialized", "InvalidEncoding", "BadSignature", "NotArmed", "AlreadyArmed", "NotUpgradeAuthority", "NoPendingUpgrade", "UpgradePending", "TooEarly", "BufferMismatch", "BufferNotHeldByGuard", "BufferHashMismatch", "NotUpgradeable"].map((n, i) => [0x4b530000 + i + 1, `Keystub Authority: ${n}`]),
  ),
};

// ───────────────────────── loader-v3 instructions ─────────────────────────

const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n: number | bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };

export const loader = {
  initializeBuffer: (buffer: PublicKey, authority: PublicKey) =>
    new TransactionInstruction({ programId: LOADER, data: u32(0), keys: [{ pubkey: buffer, isSigner: false, isWritable: true }, { pubkey: authority, isSigner: false, isWritable: false }] }),
  write: (buffer: PublicKey, authority: PublicKey, offset: number, bytes: Uint8Array) =>
    new TransactionInstruction({ programId: LOADER, data: Buffer.concat([u32(1), u32(offset), u64(bytes.length), Buffer.from(bytes)]), keys: [{ pubkey: buffer, isSigner: false, isWritable: true }, { pubkey: authority, isSigner: true, isWritable: false }] }),
  upgrade: (programData: PublicKey, program: PublicKey, buffer: PublicKey, spill: PublicKey, authority: PublicKey) =>
    new TransactionInstruction({
      programId: LOADER, data: u32(3),
      keys: [
        { pubkey: programData, isSigner: false, isWritable: true }, { pubkey: program, isSigner: false, isWritable: true },
        { pubkey: buffer, isSigner: false, isWritable: true }, { pubkey: spill, isSigner: false, isWritable: true },
        { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false }, { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
        { pubkey: authority, isSigner: true, isWritable: false },
      ],
    }),
  /** ExtendProgram (legacy, no authority): grow ProgramData, payer funds it. */
  extend: (programData: PublicKey, program: PublicKey, payer: PublicKey, bytes: number) =>
    new TransactionInstruction({
      programId: LOADER, data: Buffer.concat([u32(6), u32(bytes)]),
      keys: [
        { pubkey: programData, isSigner: false, isWritable: true }, { pubkey: program, isSigner: false, isWritable: true },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }, { pubkey: payer, isSigner: true, isWritable: true },
      ],
    }),
  /** ExtendProgramChecked: grow ProgramData (authority must sign). */
  extendChecked: (programData: PublicKey, program: PublicKey, authority: PublicKey, payer: PublicKey, bytes: number) =>
    new TransactionInstruction({
      programId: LOADER, data: Buffer.concat([u32(9), u32(bytes)]),
      keys: [
        { pubkey: programData, isSigner: false, isWritable: true }, { pubkey: program, isSigner: false, isWritable: true },
        { pubkey: authority, isSigner: true, isWritable: false }, { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        { pubkey: payer, isSigner: true, isWritable: true },
      ],
    }),
  setAuthority: (account: PublicKey, current: PublicKey, next: PublicKey | null) =>
    new TransactionInstruction({
      programId: LOADER, data: u32(4),
      keys: [{ pubkey: account, isSigner: false, isWritable: true }, { pubkey: current, isSigner: true, isWritable: false }, ...(next ? [{ pubkey: next, isSigner: false, isWritable: false }] : [])],
    }),
};

export const programDataAddress = (program: PublicKey) => PublicKey.findProgramAddressSync([program.toBytes()], LOADER)[0];

/** Upload `elf` into a fresh buffer whose authority is `authority` (forged when it isn't ours). */
export function uploadBuffer(f: Fork, payer: Keypair, authority: PublicKey, elf: Uint8Array, forgeAuthority: boolean, extraSpace = 0) {
  const buffer = Keypair.generate();
  const space = 37 + elf.length + extraSpace;
  const rent = Number(f.inner.minimumBalanceForRentExemption(BigInt(space)));
  const auth = forgeAuthority ? [authority] : [];
  let r = f.send([SystemProgram.createAccount({ fromPubkey: payer.publicKey, newAccountPubkey: buffer.publicKey, lamports: rent, space, programId: LOADER }), loader.initializeBuffer(buffer.publicKey, authority)], payer, [buffer]);
  if (!r.ok) return { buffer: buffer.publicKey, ...r };
  const CHUNK = 900;
  for (let o = 0; o < elf.length; o += CHUNK) {
    r = f.send([loader.write(buffer.publicKey, authority, o, elf.subarray(o, o + CHUNK))], payer, [], auth);
    if (!r.ok) return { buffer: buffer.publicKey, ...r };
  }
  return { buffer: buffer.publicKey, ...r };
}

// ───────────────────────── mainnet snapshots ─────────────────────────

const DATA = new URL("../data/", import.meta.url);

export async function snapshot(name: string, keys: string[], refresh = false): Promise<{ slot: number; accounts: Snap[] }> {
  mkdirSync(DATA, { recursive: true });
  const file = new URL(`fork-${name}.json`, DATA);
  if (!refresh && existsSync(file)) return JSON.parse(readFileSync(file, "utf8"));
  const accounts: Snap[] = [];
  let slot = 0;
  for (let i = 0; i < keys.length; i += 100) {
    const r: any = await rpc("getMultipleAccounts", [keys.slice(i, i + 100), { encoding: "base64", commitment: "finalized" }]);
    slot = r.context.slot;
    r.value.forEach((a: any, j: number) => a && accounts.push({ pubkey: keys[i + j], lamports: a.lamports, owner: a.owner, executable: a.executable, data: a.data[0] }));
  }
  const out = { slot, accounts };
  writeFileSync(file, JSON.stringify(out));
  return out;
}

export async function programAccounts(program: string, dataSize?: number): Promise<string[]> {
  const filters = dataSize ? [{ dataSize }] : [];
  const r: any[] = await rpc("getProgramAccounts", [program, { encoding: "base64", filters, dataSlice: { offset: 0, length: 0 }, commitment: "finalized" }]);
  return r.map((x) => x.pubkey);
}

export const sol = (l: number) => `${(l / 1e9).toFixed(6)} SOL`;

// Q-Day Census: who really controls the code that Solana users run every day?
//
// 1. Sample recent mainnet blocks and rank programs by how many real (non-vote)
//    transactions touch them.
// 2. For each program, read who can replace its code (upgrade authority) and
//    follow the chain to the keys at the root: none, one Ed25519 keypair, or a
//    Squads multisig whose members are Ed25519 keypairs (and whose own program
//    can itself be upgraded).
// 3. Find "hidden crypto": programs that verify Ed25519 / secp256k1 / secp256r1
//    signatures *inside* the program (signed oracle prices, signed quotes,
//    bridge guardians). Recovery keys protect transaction signatures; they do
//    not protect these.
//
// Everything here is public onchain data, read through public RPC.
// Usage: NODE_USE_ENV_PROXY=1 node src/census.ts [--blocks 40] [--top 120]

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { PublicKey } from "@solana/web3.js";
import { rpc, getAccounts } from "./rpc.ts";

const args = process.argv.slice(2);
const arg = (k: string, d: number) => {
  const i = args.indexOf(k);
  return i >= 0 ? Number(args[i + 1]) : d;
};
const N_BLOCKS = arg("--blocks", 40);
const TOP = arg("--top", 120);
const SPAN = arg("--span", 216_000); // ~1 day of slots

const NAMES: Record<string, string> = JSON.parse(readFileSync(new URL("../data/names.json", import.meta.url), "utf8"));

const UPGRADEABLE = "BPFLoaderUpgradeab1e11111111111111111111111";
const LOADER_V4 = "LoaderV411111111111111111111111111111111111";
const IMMUTABLE_LOADERS = new Set(["BPFLoader1111111111111111111111111111111111", "BPFLoader2111111111111111111111111111111111"]);
const NATIVE_LOADER = "NativeLoader1111111111111111111111111111111";
const SQUADS_V4 = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf";
const SQUADS_V3 = "SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu";
const PRECOMPILES: Record<string, string> = {
  Ed25519SigVerify111111111111111111111111111: "ed25519",
  KeccakSecp256k11111111111111111111111111111: "secp256k1",
  Secp256r1SigVerify1111111111111111111111111: "secp256r1",
};
const IX_SYSVAR = "Sysvar1nstructions1111111111111111111111111";
const VOTE = "Vote111111111111111111111111111111111111111";
// Builtins and infrastructure that are not "apps": counted, never ranked.
const SKIP_RANK = new Set([
  "11111111111111111111111111111111", "ComputeBudget111111111111111111111111111111", VOTE,
  "AddressLookupTab1e1111111111111111111111111", "Stake11111111111111111111111111111111111111",
  "Config1111111111111111111111111111111111111", UPGRADEABLE, LOADER_V4, NATIVE_LOADER,
  ...IMMUTABLE_LOADERS, ...Object.keys(PRECOMPILES),
]);

const name = (id: string) => NAMES[id] ?? null;
const onCurve = (k: string) => PublicKey.isOnCurve(new PublicKey(k).toBytes());
const disc = (s: string) => createHash("sha256").update(s).digest().subarray(0, 8);
const MULTISIG_V4_DISC = disc("account:Multisig");
const MULTISIG_V3_DISC = disc("account:Ms");
const pk = (b: Buffer, o: number) => new PublicKey(b.subarray(o, o + 32)).toBase58();
const ZERO = "11111111111111111111111111111111";

// ───────────────────────── 1. block sample ─────────────────────────

type Usage = { txs: number; top: number; cpi: number };
type Hidden = { scheme: string; txs: number; readsIxSysvar: number };

async function sampleBlocks() {
  const tip: number = await rpc("getSlot", [{ commitment: "finalized" }]);
  const step = Math.floor(SPAN / N_BLOCKS);
  const usage = new Map<string, Usage>();
  const hidden = new Map<string, Map<string, Hidden>>(); // program -> scheme -> stats
  const precompileTxs: Record<string, number> = { ed25519: 0, secp256k1: 0, secp256r1: 0 };
  const txSets: string[][] = [];
  let txs = 0, nonVote = 0, blocks = 0, firstSlot = Infinity, lastSlot = 0, firstTime = 0, lastTime = 0;

  const slots = Array.from({ length: N_BLOCKS }, (_, i) => tip - 50 - i * step);
  await Promise.all(slots.map(async (s0) => {
    let b: any = null, s = s0;
    for (let k = 0; k < 6 && !b; k++, s--) {
      b = await rpc("getBlock", [s, { encoding: "json", maxSupportedTransactionVersion: 1, transactionDetails: "full", rewards: false, commitment: "finalized" }]);
    }
    if (!b) return;
    blocks++;
    firstSlot = Math.min(firstSlot, s + 1); lastSlot = Math.max(lastSlot, s + 1);
    if (b.blockTime) { firstTime = firstTime ? Math.min(firstTime, b.blockTime) : b.blockTime; lastTime = Math.max(lastTime, b.blockTime); }
    for (const t of b.transactions) {
      txs++;
      const msg = t.transaction.message;
      const keys: string[] = [...msg.accountKeys, ...(t.meta?.loadedAddresses?.writable ?? []), ...(t.meta?.loadedAddresses?.readonly ?? [])];
      const topIds: string[] = msg.instructions.map((ix: any) => keys[ix.programIdIndex]);
      if (topIds.every((p) => p === VOTE || p === "ComputeBudget111111111111111111111111111111")) continue;
      if (t.meta?.err) continue; // count only transactions that landed successfully
      nonVote++;
      const inner: any[] = (t.meta?.innerInstructions ?? []).flatMap((g: any) => g.instructions);
      const seen = new Set<string>();
      const touch = (p: string, kind: "top" | "cpi") => {
        const u = usage.get(p) ?? { txs: 0, top: 0, cpi: 0 };
        if (!seen.has(p)) { u.txs++; seen.add(p); }
        u[kind]++;
        usage.set(p, u);
      };
      topIds.forEach((p) => touch(p, "top"));
      inner.forEach((ix) => touch(keys[ix.programIdIndex], "cpi"));
      txSets.push([...seen].filter((p) => !SKIP_RANK.has(p)));

      const schemes = [...new Set(topIds.filter((p) => PRECOMPILES[p]).map((p) => PRECOMPILES[p]))];
      if (!schemes.length) continue;
      schemes.forEach((sc) => precompileTxs[sc]++);
      // Which programs consumed the precompile result? The ones that read the
      // instructions sysvar (that's how a program checks a precompile ran).
      const readers = new Set<string>();
      const all = [...msg.instructions, ...inner];
      for (const ix of all) {
        const p = keys[ix.programIdIndex];
        if (PRECOMPILES[p] || SKIP_RANK.has(p)) continue;
        if ((ix.accounts as number[]).some((a) => keys[a] === IX_SYSVAR)) readers.add(p);
      }
      const coPresent = new Set(topIds.filter((p) => !PRECOMPILES[p] && !SKIP_RANK.has(p)));
      for (const p of new Set([...readers, ...coPresent])) {
        const m = hidden.get(p) ?? new Map<string, Hidden>();
        for (const sc of schemes) {
          const h = m.get(sc) ?? { scheme: sc, txs: 0, readsIxSysvar: 0 };
          h.txs++;
          if (readers.has(p)) h.readsIxSysvar++;
          m.set(sc, h);
        }
        hidden.set(p, m);
      }
    }
    process.stderr.write(`  block ${s + 1}: ${b.transactions.length} txs\n`);
  }));
  return { usage, hidden, precompileTxs, txSets, meta: { blocks, txs, nonVote, firstSlot, lastSlot, firstTime, lastTime } };
}

// ───────────────────────── 2. authority chains ─────────────────────────

type Authority =
  | { kind: "native" }
  | { kind: "immutable"; why: string }
  | { kind: "keypair"; key: string }
  | { kind: "squads"; version: 3 | 4; multisig: string; vault: string; threshold: number; members: string[]; configAuthority: string | null; timeLockSec: number }
  | { kind: "pda"; key: string; owner: string | null; note: string }
  | { kind: "missing" };

type ProgramInfo = { id: string; loader: string | null; programData?: string; deploySlot?: number; authority: Authority };

async function readPrograms(ids: string[]): Promise<Map<string, ProgramInfo>> {
  const accts = await getAccounts(ids, { offset: 0, length: 48 });
  const out = new Map<string, ProgramInfo>();
  const pdLookups: { id: string; pd: string }[] = [];
  ids.forEach((id, i) => {
    const a = accts[i];
    if (!a || !a.executable) { out.set(id, { id, loader: a?.owner ?? null, authority: { kind: "missing" } }); return; }
    if (a.owner === NATIVE_LOADER) out.set(id, { id, loader: a.owner, authority: { kind: "native" } });
    else if (IMMUTABLE_LOADERS.has(a.owner)) out.set(id, { id, loader: a.owner, authority: { kind: "immutable", why: "legacy loader, no upgrade path" } });
    else if (a.owner === UPGRADEABLE && a.data.readUInt32LE(0) === 2) pdLookups.push({ id, pd: pk(a.data, 4) });
    else if (a.owner === LOADER_V4) {
      const status = Number(a.data.readBigUInt64LE(40));
      const auth = pk(a.data, 8);
      out.set(id, { id, loader: a.owner, authority: status === 2 ? { kind: "immutable", why: "loader-v4 finalized" } : { kind: "pda", key: auth, owner: null, note: "loader-v4 authority" } });
    } else out.set(id, { id, loader: a.owner, authority: { kind: "missing" } });
  });
  const pds = await getAccounts(pdLookups.map((x) => x.pd), { offset: 0, length: 45 });
  pdLookups.forEach(({ id, pd }, i) => {
    const d = pds[i]?.data;
    const info: ProgramInfo = { id, loader: UPGRADEABLE, programData: pd, authority: { kind: "missing" } };
    if (d && d.readUInt32LE(0) === 3) {
      info.deploySlot = Number(d.readBigUInt64LE(4));
      info.authority = d[12] === 0 ? { kind: "immutable", why: "upgrade authority set to None" } : { kind: "pda", key: pk(d, 13), owner: null, note: "" };
    }
    out.set(id, info);
  });
  // classify keys
  const keys = [...out.values()].filter((p) => p.authority.kind === "pda").map((p) => (p.authority as any).key as string);
  const uniq = [...new Set(keys)];
  const authAccts = await getAccounts(uniq, { offset: 0, length: 0 });
  const authInfo = new Map(uniq.map((k, i) => [k, authAccts[i]]));
  for (const p of out.values()) {
    if (p.authority.kind !== "pda") continue;
    const k = p.authority.key;
    if (onCurve(k)) p.authority = { kind: "keypair", key: k };
    else p.authority = { kind: "pda", key: k, owner: authInfo.get(k)?.owner ?? null, note: "" };
  }
  return out;
}

/** Find the Squads multisig that owns a vault/authority PDA, by reading the PDA's own transaction history. */
const squadsCache = new Map<string, Authority | null>();
async function resolveSquads(authority: string): Promise<Authority | null> {
  if (squadsCache.has(authority)) return squadsCache.get(authority)!;
  let result: Authority | null = null;
  try {
    const sigs: any[] = (await rpc("getSignaturesForAddress", [authority, { limit: 15, commitment: "finalized" }])) ?? [];
    const candidates = new Set<string>();
    for (const s of sigs.slice(0, 6)) {
      const t: any = await rpc("getTransaction", [s.signature, { encoding: "json", maxSupportedTransactionVersion: 1, commitment: "finalized" }]);
      if (!t) continue;
      const keys: string[] = [...t.transaction.message.accountKeys, ...(t.meta?.loadedAddresses?.writable ?? []), ...(t.meta?.loadedAddresses?.readonly ?? [])];
      if (!keys.includes(SQUADS_V4) && !keys.includes(SQUADS_V3)) continue;
      keys.forEach((k) => candidates.add(k));
      if (candidates.size > 80) break;
    }
    if (candidates.size) {
      const list = [...candidates];
      const accts = await getAccounts(list);
      for (let i = 0; i < list.length && !result; i++) {
        const a = accts[i];
        if (!a) continue;
        if (a.owner === SQUADS_V4 && a.data.subarray(0, 8).equals(MULTISIG_V4_DISC)) {
          for (let idx = 0; idx < 8; idx++) {
            const [vault] = PublicKey.findProgramAddressSync([Buffer.from("multisig"), new PublicKey(list[i]).toBytes(), Buffer.from("vault"), Buffer.from([idx])], new PublicKey(SQUADS_V4));
            if (vault.toBase58() !== authority) continue;
            const d = a.data;
            let o = 8 + 32;
            const configAuthority = pk(d, o); o += 32;
            const threshold = d.readUInt16LE(o); o += 2;
            const timeLockSec = d.readUInt32LE(o); o += 4;
            o += 16; // transaction_index, stale_transaction_index
            o += d[o] === 1 ? 33 : 1; // rent_collector Option<Pubkey>
            o += 1; // bump
            const n = d.readUInt32LE(o); o += 4;
            const members: string[] = [];
            for (let m = 0; m < n; m++) { members.push(pk(d, o)); o += 33; }
            result = { kind: "squads", version: 4, multisig: list[i], vault: authority, threshold, members, configAuthority: configAuthority === ZERO ? null : configAuthority, timeLockSec };
            break;
          }
        } else if (a.owner === SQUADS_V3 && a.data.subarray(0, 8).equals(MULTISIG_V3_DISC)) {
          const d = a.data;
          const threshold = d.readUInt16LE(8);
          const authCount = d.readUInt16LE(10);
          for (let idx = 0; idx <= Math.max(authCount, 2); idx++) {
            const ib = Buffer.alloc(4); ib.writeUInt32LE(idx);
            const [pda] = PublicKey.findProgramAddressSync([Buffer.from("squad"), new PublicKey(list[i]).toBytes(), ib, Buffer.from("authority")], new PublicKey(SQUADS_V3));
            if (pda.toBase58() !== authority) continue;
            let o = 8 + 2 + 2 + 4 + 4 + 1 + 32 + 1;
            const n = d.readUInt32LE(o); o += 4;
            const members: string[] = [];
            for (let m = 0; m < n; m++) { members.push(pk(d, o)); o += 32; }
            result = { kind: "squads", version: 3, multisig: list[i], vault: authority, threshold, members, configAuthority: null, timeLockSec: 0 };
            break;
          }
        }
      }
    }
  } catch (e) {
    process.stderr.write(`  squads lookup failed for ${authority}: ${(e as Error).message}\n`);
  }
  squadsCache.set(authority, result);
  return result;
}

// ───────────────────────── 3. verdicts ─────────────────────────

type Verdict = { falls: boolean; forgeries: number | null; line: string; inherits: string[] };

function verdict(a: Authority): Verdict {
  switch (a.kind) {
    case "native": return { falls: false, forgeries: null, line: "Built into the validator. Covered by the core protocol upgrade.", inherits: [] };
    case "immutable": return { falls: false, forgeries: null, line: "No upgrade key. The code cannot be swapped.", inherits: [] };
    case "keypair": return { falls: true, forgeries: 1, line: "One forged Ed25519 signature replaces the code.", inherits: [] };
    case "squads": {
      const allEd = a.members.every(onCurve);
      const via = a.configAuthority ? `, or 1 from its config authority` : "";
      return {
        falls: allEd,
        forgeries: a.configAuthority ? 1 : a.threshold,
        line: `${a.threshold}-of-${a.members.length} Squads v${a.version} multisig: ${a.threshold} forged Ed25519 signatures${via} replace the code${a.timeLockSec ? ` after a ${Math.round(a.timeLockSec / 3600)}h time lock` : ""}.`,
        inherits: [a.version === 4 ? SQUADS_V4 : SQUADS_V3],
      };
    }
    case "pda": {
      const prog = a.owner && a.owner !== "11111111111111111111111111111111" ? a.owner : null;
      return {
        falls: true, forgeries: null,
        line: prog
          ? `Controlled by an account of ${name(prog) ?? prog}. Its root is whoever signs for that program, today an Ed25519 key.`
          : "Controlled by a program-derived address we could not trace to its multisig or governance. Every signer path to it today ends in Ed25519 keys.",
        inherits: prog ? [prog] : [],
      };
    }
    case "missing": return { falls: false, forgeries: null, line: "Not an executable program account.", inherits: [] };
  }
}

// ───────────────────────── names from security.txt ─────────────────────────
// Many programs embed a security.txt (name, project_url, contacts) in their ELF.

const SECTXT_PATH = new URL("../data/security-txt.json", import.meta.url);
const SECTXT: Record<string, Record<string, string>> = (() => {
  try { return JSON.parse(readFileSync(SECTXT_PATH, "utf8")); } catch { return {}; }
})();

function parseSecurityTxt(elf: Buffer): Record<string, string> | null {
  const begin = Buffer.from("=======BEGIN SECURITY.TXT V1=======\0");
  const end = Buffer.from("=======END SECURITY.TXT V1=======\0");
  const s = elf.indexOf(begin);
  if (s < 0) return null;
  const e = elf.indexOf(end, s);
  if (e < 0) return null;
  const parts = elf.subarray(s + begin.length, e).toString("utf8").split("\0");
  const out: Record<string, string> = {};
  for (let i = 0; i + 1 < parts.length; i += 2) out[parts[i]] = parts[i + 1];
  return out;
}

async function securityTxtNames(progs: ProgramInfo[]) {
  const todo = progs.filter((p) => !(p.id in SECTXT));
  process.stderr.write(`Reading security.txt from ${todo.length} program binaries...\n`);
  await Promise.all(todo.map(async (p) => {
    try {
      const r: any = await rpc("getAccountInfo", [p.programData, { encoding: "base64", commitment: "confirmed" }]);
      const elf = r?.value ? Buffer.from(r.value.data[0], "base64") : null;
      SECTXT[p.id] = (elf && parseSecurityTxt(elf)) ?? {};
    } catch { /* leave unnamed */ }
  }));
  writeFileSync(SECTXT_PATH, JSON.stringify(SECTXT, null, 1));
  for (const [id, t] of Object.entries(SECTXT)) if (t.name && !NAMES[id]) NAMES[id] = t.name.slice(0, 60);
}

// ───────────────────────── run ─────────────────────────

async function main() {
  const t0 = Date.now();
  process.stderr.write(`Sampling ${N_BLOCKS} mainnet blocks across the last ${SPAN.toLocaleString()} slots...\n`);
  const { usage, hidden, precompileTxs, txSets, meta } = await sampleBlocks();

  const ranked = [...usage.entries()].filter(([p]) => !SKIP_RANK.has(p)).sort((a, b) => b[1].txs - a[1].txs);
  const topIds = ranked.slice(0, TOP).map(([p]) => p);
  const hiddenIds = [...hidden.keys()];
  const extra = ["winter5vMwvf51xrSVPTxbAAD6qiSTmPeRTSizMCQCa", SQUADS_V4, SQUADS_V3, "GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw"];
  const ids = [...new Set([...topIds, ...hiddenIds, ...extra])];
  process.stderr.write(`Reading upgrade authorities for ${ids.length} programs...\n`);
  const progs = await readPrograms(ids);

  // resolve PDAs that look like Squads vaults (system-owned or empty)
  const pdas = [...progs.values()].filter((p) => p.authority.kind === "pda" && (!(p.authority as any).owner || (p.authority as any).owner === "11111111111111111111111111111111"));
  process.stderr.write(`Resolving ${pdas.length} PDA authorities to multisigs...\n`);
  await Promise.all(pdas.map(async (p) => {
    const sq = await resolveSquads((p.authority as any).key);
    if (sq) p.authority = sq;
  }));

  // make sure every inherited program is resolved too (e.g. Squads itself)
  const inheritIds = [...new Set([...progs.values()].flatMap((p) => verdict(p.authority).inherits))].filter((i) => !progs.has(i));
  if (inheritIds.length) (await readPrograms(inheritIds)).forEach((v, k) => progs.set(k, v));

  await securityTxtNames([...progs.values()].filter((p) => !name(p.id) && p.programData));

  const rows = ids.map((id) => {
    const p = progs.get(id)!;
    const u = usage.get(id) ?? { txs: 0, top: 0, cpi: 0 };
    const v = verdict(p.authority);
    const h = hidden.get(id);
    return {
      id, name: name(id), project: SECTXT[id]?.project_url ?? null, loader: p.loader, programData: p.programData ?? null, deploySlot: p.deploySlot ?? null,
      txShare: meta.nonVote ? u.txs / meta.nonVote : 0, txs: u.txs, ranked: topIds.includes(id),
      authority: p.authority, verdict: v,
      hiddenCrypto: h ? [...h.values()].filter((x) => x.readsIxSysvar > 0) : [],
    };
  });

  // a program that inherits from an upgradeable program also falls if that one falls
  const byId = new Map(rows.map((r) => [r.id, r]));
  for (const r of rows) {
    r.verdict.inherits = r.verdict.inherits.filter((i) => {
      const known = byId.get(i)?.verdict.falls;
      if (known !== undefined) return known;
      const p = progs.get(i);
      return p ? verdict(p.authority).falls : false;
    });
  }

  const ranks = rows.filter((r) => r.ranked);
  const falls = ranks.filter((r) => r.verdict.falls);
  const touched = (filter: (r: (typeof rows)[number]) => boolean) => {
    // share of sampled transactions that touch at least one program matching filter: upper bound via max
    return Math.max(0, ...ranks.filter(filter).map((r) => r.txShare));
  };
  // Share of real transactions that run at least one program whose code an attacker could replace on Q-Day.
  const fallingIds = new Set(ranks.filter((r) => r.verdict.falls).map((r) => r.id));
  const txTouchingFalling = txSets.filter((set) => set.some((p) => fallingIds.has(p))).length;
  const report = {
    generatedAt: new Date().toISOString(),
    rpc: "public mainnet RPC",
    sample: meta,
    precompileTxs,
    totals: {
      ranked: ranks.length,
      falls: falls.length,
      immutable: ranks.filter((r) => r.authority.kind === "immutable").length,
      native: ranks.filter((r) => r.authority.kind === "native").length,
      keypair: ranks.filter((r) => r.authority.kind === "keypair").length,
      squads: ranks.filter((r) => r.authority.kind === "squads").length,
      pda: ranks.filter((r) => r.authority.kind === "pda").length,
      oneForgery: ranks.filter((r) => r.verdict.forgeries === 1).length,
      pqRoot: 0,
      busiestFallingShare: touched((r) => r.verdict.falls),
      txTouchingFalling,
      txTouchingFallingShare: meta.nonVote ? txTouchingFalling / meta.nonVote : 0,
      hiddenCryptoPrograms: rows.filter((r) => r.hiddenCrypto.length).length,
    },
    programs: rows,
  };
  mkdirSync(new URL("../data/", import.meta.url), { recursive: true });
  writeFileSync(new URL("../data/census.json", import.meta.url), JSON.stringify(report, null, 1));
  process.stderr.write(`Done in ${Math.round((Date.now() - t0) / 1000)}s: ${meta.blocks} blocks, ${meta.nonVote} non-vote txs, ${ranks.length} programs ranked, ${falls.length} fall on Q-Day.\n`);
}

main().catch((e) => { console.error(e); process.exit(1); });

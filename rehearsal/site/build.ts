// Builds site/index.html from the rehearsal's data files.
// Usage: node site/build.ts
import { readFileSync, writeFileSync } from "node:fs";

const read = (p: string) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
const census = read("../data/census.json");
const heist = read("../data/heist-winterwallet.json");

const programs = census.programs
  .filter((p: any) => p.ranked || p.hiddenCrypto.length || p.id === heist.program)
  .map((p: any) => {
    const a = p.authority;
    return {
      id: p.id,
      n: p.name ?? null,
      share: Math.round(p.txShare * 10000) / 100,
      k: a.kind,
      th: a.kind === "squads" ? a.threshold : null,
      m: a.kind === "squads" ? a.members.length : null,
      v: a.kind === "squads" ? a.version : null,
      cfg: a.kind === "squads" ? !!a.configAuthority : false,
      lock: a.kind === "squads" ? a.timeLockSec : 0,
      key: a.kind === "keypair" ? a.key : a.kind === "squads" ? a.multisig : a.key ?? null,
      falls: p.verdict.falls,
      f: p.verdict.forgeries,
      line: p.verdict.line,
      proof: p.forkProof ? { ok: p.forkProof.replaced, how: p.forkProof.method, forged: p.forkProof.forged, err: p.forkProof.error ?? null } : null,
      hid: p.hiddenCrypto.map((h: any) => h.scheme),
      ranked: p.ranked,
    };
  });

const t = census.totals;
const data = {
  at: census.sweptAt ?? census.generatedAt,
  sample: census.sample,
  totals: t,
  precompileTxs: census.precompileTxs,
  programs,
  heist: {
    program: heist.program, name: heist.name, slot: heist.slot, authority: heist.authority, vaults: heist.vaults,
    vaultLamports: heist.vaultLamports, elfBytes: heist.elfBytes, elfSha256: heist.elfSha256, payloadBytes: heist.payloadBytes,
    delay: heist.delaySlots, guard: heist.guard, stolenUnguarded: heist.stolenUnguarded, stolenGuarded: heist.stolenGuarded,
    steps: heist.steps.map((s: any) => ({ a: s.act, who: s.actor, t: s.title, ok: s.ok, e: s.error ?? null, cu: s.cu ?? 0, note: s.note ?? null })),
  },
};

const tpl = readFileSync(new URL("./index.template.html", import.meta.url), "utf8");
const json = JSON.stringify(data).replace(/</g, "\\u003c");
writeFileSync(new URL("./index.html", import.meta.url), tpl.replace("/*DATA*/null", json));
console.log(`site/index.html: ${programs.length} programs, ${(json.length / 1024).toFixed(1)} KB of data`);

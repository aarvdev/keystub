// Minimal JSON-RPC client for public Solana RPC: retries on rate limits and
// transient errors, and caps concurrent requests so the public endpoint stays happy.

const RPC = process.env.RPC_URL ?? "https://api.mainnet-beta.solana.com";
const MAX_INFLIGHT = Number(process.env.RPC_CONCURRENCY ?? 3);

let inflight = 0;
const waiters: (() => void)[] = [];
async function slot() {
  if (inflight < MAX_INFLIGHT) { inflight++; return; }
  await new Promise<void>((r) => waiters.push(r));
  inflight++;
}
function release() {
  inflight--;
  waiters.shift()?.();
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function rpc<T = any>(method: string, params: unknown[], tries = 8): Promise<T> {
  let delay = 600;
  for (let i = 0; i < tries; i++) {
    await slot();
    try {
      const res = await fetch(RPC, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: AbortSignal.timeout(60_000),
      });
      if (res.status === 429 || res.status >= 500) throw new Error(`HTTP ${res.status}`);
      const j: any = await res.json();
      if (j.error) {
        // -32007 skipped slot, -32009 missing slot: not retryable
        if ([-32007, -32009, -32004].includes(j.error.code)) return null as T;
        if (j.error.code === -32005 || /rate|limit/i.test(j.error.message)) throw new Error(j.error.message);
        throw Object.assign(new Error(`${method}: ${j.error.message}`), { fatal: true });
      }
      return j.result as T;
    } catch (e: any) {
      if (e.fatal || i === tries - 1) throw e;
      await sleep(delay);
      delay = Math.min(delay * 2, 15_000);
    } finally {
      release();
    }
  }
  throw new Error("unreachable");
}

export type RawAccount = { lamports: number; owner: string; data: Buffer; executable: boolean } | null;

/** getMultipleAccounts in chunks of 100, base64, optional data slice. */
export async function getAccounts(keys: string[], slice?: { offset: number; length: number }): Promise<RawAccount[]> {
  const out: RawAccount[] = [];
  for (let i = 0; i < keys.length; i += 100) {
    const chunk = keys.slice(i, i + 100);
    const cfg: any = { encoding: "base64", commitment: "confirmed" };
    if (slice) cfg.dataSlice = slice;
    const r: any = await rpc("getMultipleAccounts", [chunk, cfg]);
    for (const a of r.value) {
      out.push(a ? { lamports: a.lamports, owner: a.owner, data: Buffer.from(a.data[0], "base64"), executable: a.executable } : null);
    }
  }
  return out;
}

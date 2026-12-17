# Keystub (working name)

A quantum-safe vault for SOL and SPL tokens on Solana. Funds sit in a PDA that only
moves when a **Winternitz one-time signature** (hash-based, post-quantum) checks out.
Every send uses a fresh key, like tearing one ticket off a roll.

## Q-Day Rehearsal and Keystub Authority (Quantum Solana)

A quantum-safe vault is only as safe as the program behind it. [`rehearsal/`](rehearsal/) copies real mainnet
state into a local fork, switches Q-Day on (any Ed25519 signature forgeable), and shows that 143 of Solana's
150 busiest programs can have their code replaced, proving it for 120 of 122 by actually replacing their code
on the fork. It then drains every live Winterwallet vault without a single Winternitz signature, and runs the
same attack against [`authority/`](authority/), a Falcon-512 upgrade authority with a public delay, which holds.

## No SOL needed to launch

Keystub deploys **no program of its own**. It uses Blueshift's open-source Winterwallet
program, already live on mainnet and devnet:

- Program: `winter5vMwvf51xrSVPTxbAAD6qiSTmPeRTSizMCQCa`
- Upgrade authority: `21VbD6sGvLyuvkwLZMTXnuYJmPiAWUBDkdeH68q2sPyT` (Blueshift)
- Deployed binary sha256: `9c27f60e342f3f9c25b73c82e2c5dd5f7578e2c71dea19cf3c0fa8e7c8625068` (same on mainnet and devnet)
- Not audited. The program is upgradeable by its owner.

Users pay their own vault rent and network fees with their normal wallet (the "fee wallet").
The site is static, so it can be hosted for free (Vercel, Cloudflare Pages, Netlify).

## Run

```bash
npm install
cp .env.example .env     # set VITE_RPC_MAINNET (public mainnet RPC refuses browsers)
npm run dev
npm run build            # static site in dist/
npx vitest run           # all tests
```

## How it works

- `src/lib/wots.ts`: Winternitz keys, signing and Merkle roots. A TypeScript port of
  Blueshift's Rust core, tested byte-for-byte against their Rust-generated fixtures.
  Vaults are compatible with the Winterwallet CLI (same words → same vault).
- `src/lib/vault.ts`: activate, deposit, send SOL or tokens, close, and key-position recovery.
- `src/sdk/`: Blueshift's TypeScript instruction builders (MIT, vendored, see `src/sdk/LICENSE`).
- One-time-key safety: a signed send is saved before it is broadcast, and the app will only
  re-send that exact message until it lands. Activation is verified on-chain before deposits
  unlock, and words from a closed vault can't be re-activated.

## Tests

- `test/wots.test.ts`: signatures and roots match the Rust fixtures exactly.
- `test/sdk.index.test.ts`: Blueshift's SDK tests.
- `test/vault-e2e.test.ts`: full lifecycle (activate, deposit, SOL send, replay rejection,
  rent-reserve rejection and retry, token deposit/send, position recovery, close, tamper
  rejection) run in LiteSVM against the exact mainnet program binary.

# Q-Day Rehearsal

**A dress rehearsal of Q-Day on a copy of Solana mainnet, and the fix for what it finds.**

Solana's post-quantum plan (Solana Foundation, 3 Dec 2026) protects *accounts*: users pre-register post-quantum recovery keys, and the network moves to them if a scheme breaks. This rehearsal asks the next question: what about the *code* those accounts trust?

On Solana, almost every program can have its code replaced by its upgrade authority, and that authority is an Ed25519 key, alone or as the members of a multisig. PDAs are only as safe as the program that signs for them. So we copied real mainnet state into a local fork, switched Q-Day on, and tried to replace the code of the busiest programs on Solana.

## What we found (mainnet slots 482,316,494 to 482,529,794)

| | |
|---|---|
| Busiest programs sampled | **150**, ranked by 18,615 successful transactions in 80 blocks |
| Can have their code replaced on Q-Day | **143** (79 single keypairs, 57 Squads multisigs, 7 other PDAs that trace back to Ed25519 signers) |
| Fall to a single forged signature | **81** |
| Code actually replaced on the fork | **120 of 122** tried: the real loader, and for multisigs the real Squads v4 program with exactly `threshold` forged member signatures and any time lock waited out |
| Sampled transactions that ran at least one of them | **88%** |
| Programs that verify Ed25519 signatures *inside* their own code | **16**. Account recovery keys do not reach these checks |
| Programs with a post-quantum root of trust | **0** |

The two programs not replaced on the fork are tiny (a few hundred bytes to 3.4 KB) and could not be grown to fit our 4,952-byte payload in the fork's runtime. They are reported as failures, not counted.

## The rehearsal: three acts

Target: **Winterwallet**, Blueshift's Winternitz vault, the post-quantum vault Keystub itself runs on. Its vaults are quantum-safe: moving funds needs a hash-based one-time signature. Its upgrade authority is one Ed25519 key.

```
npm run heist
```

- **Act 1, today.** The attacker cannot sign as the upgrade authority. Rejected by the network.
- **Act 2, Q-Day, as deployed.** Calling the vaults directly still fails: the Winternitz checks hold. Then the attacker signs as the upgrade authority, uploads a 4,952-byte payload, replaces Winterwallet's code, and empties all 22 live vaults. No Winternitz signature is ever needed.
- **Act 3, Q-Day, guarded.** The same program, with its upgrade authority moved behind Keystub Authority before Q-Day. Every attack is blocked: the old key, a forged handover, signing as the guard (a PDA has no key), a malicious buffer approved with the attacker's own Falcon key, executing without approval, tampering with the owner's release buffer, draining the vaults. Then the owner ships a real upgrade on Q-Day with a Falcon-512 approval and a public delay, and the program ends up running exactly the binary they approved (sha256 `9c27f60e…`, the same as mainnet).

## Keystub Authority

`../authority/`: a post-quantum upgrade authority for any Solana program, built with Pinocchio.

1. **InitGuard.** The current upgrade authority creates `["guard", program]` holding a Falcon-512 public key derived from the owner's seed phrase. ~190K CU.
2. **Arm.** A Falcon proof of possession, then the loader's `SetAuthorityChecked` moves the upgrade authority to the guard, which co-signs. ~321K CU.
3. **ProposeUpgrade.** The owner's Falcon signature approves the SHA-256 of the exact bytes in a buffer the guard already holds; the program hashes the buffer itself. ~346K CU for a 23.5 KB program.
4. **Public delay** (9,000 slots in the rehearsal), visible onchain.
5. **ExecuteUpgrade.** Anyone runs it once the delay has passed; the guard signs the loader's `Upgrade`.

**Cancel** withdraws a pending approval. Every approval carries a nonce, so none can be replayed. All rules live in a `no_std` core crate that the program and the signer share, and are unit tested (`cargo test --release`).

Verification uses Blueshift's `solana-falcon512` crate. Falcon keys come from the seed through the same derivation as Keystub Lifeboat, so there is nothing new to back up.

## How Q-Day is modelled

The fork is LiteSVM loaded with accounts copied from mainnet. Q-Day means exactly one thing: **a valid Ed25519 signature for any public key on the curve** (signature verification off). Everything else is real: the BPF loader, Squads v4, the programs' own code, ownership rules, and post-quantum checks inside programs. An address off the Ed25519 curve (a PDA) has no private key, so the fork refuses to "forge" one, as a real attacker would have to.

## Run it

```
npm install
npm run build:programs   # Keystub Authority, the ksauth signer, the fork-only payload (needs cargo-build-sbf)
npm run census           # sample mainnet, read every upgrade authority, follow multisigs
npm run sweep            # replace each program's code on the fork
npm run heist            # the three acts
npm run site             # site/index.html from the data
```

Uses public mainnet RPC; set `RPC_URL` to use your own. On a network with an HTTPS proxy, run Node with `NODE_USE_ENV_PROXY=1`.

## Files

| Path | What |
|---|---|
| `src/census.ts` | Block sample, upgrade authorities, Squads v3/v4 member resolution, security.txt names, in-program crypto |
| `src/sweep.ts` | Per-program code replacement on the fork (keypair and Squads v4 paths) |
| `src/heist.ts` | The three acts on Winterwallet |
| `src/fork.ts` | The fork, the faithful forging rule, loader instructions, mainnet snapshots |
| `src/authority.ts` | Keystub Authority client |
| `payload/` | The fork-only attacker payload: moves lamports out of accounts the program owns, and returns a marker on `[0x51]` |
| `data/` | Census, sweep and heist results, the Winterwallet snapshot |
| `site/` | The report page |

## Limits

- The sample ranks programs by activity, not by value held.
- Squads v3 multisigs and untraced PDAs are read from chain, not run on the fork.
- The in-program crypto count only sees programs that read the instructions sysvar in a transaction carrying a signature precompile.
- A fork shows what the code allows. Nothing here touches mainnet, and no computer that breaks Ed25519 exists today.
- Not audited. The payload exists only to prove a code swap inside a local fork.

## Built during Quantum Solana

Everything in `rehearsal/` and `authority/` was built during the hackathon, on top of Keystub (the Winternitz vault app) and Keystub Lifeboat (multi-scheme recovery keys). It uses Blueshift's open-source Falcon-512 verifier, Squads' SDK, LiteSVM and Pinocchio. MIT.

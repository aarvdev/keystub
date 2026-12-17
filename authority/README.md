# Keystub Authority

**A post-quantum upgrade authority for any Solana program.**

A program's upgrade authority can replace its code, and with it everything the program controls, including its PDAs. Today that authority is an Ed25519 key, alone or as the members of a multisig. Keystub Authority moves it into a program-derived "guard" account that has no private key at all. The guard signs a code upgrade only for the exact binary a Falcon-512 key approved, and only after a public delay.

See `../rehearsal/` for the Q-Day Rehearsal, where this program is attacked on a fork of mainnet state and survives.

| # | Instruction | Who | What |
|---|---|---|---|
| 0 | InitGuard | current upgrade authority | Creates `["guard", program]` with the owner's Falcon-512 public key and a delay |
| 1 | Arm | current upgrade authority + Falcon | Proof of possession, then `SetAuthorityChecked` to the guard |
| 2 | ProposeUpgrade | Falcon | Approves the SHA-256 of a buffer the guard holds; starts the delay |
| 3 | ExecuteUpgrade | anyone | After the delay, the guard signs the loader's `Upgrade` |
| 4 | Cancel | Falcon | Withdraws a pending approval |

Program id: `KSasTCXdz9HD8QXPXij5eQkAy41B4fQUMQihWoe4kgd` (not deployed to a public cluster yet; the deploy keypair is kept out of git).

```
cargo test --release                                     # rules, every rejection path
cargo-build-sbf --manifest-path program/Cargo.toml       # the program
cargo build --release -p keystub-authority-cli           # ksauth, the owner's signer
```

`ksauth` derives the Falcon key from the wallet's seed (same derivation as Keystub Lifeboat) and prints arm, upgrade and cancel approvals as JSON.

Layout: `core/` (`no_std`: guard layout, signed messages, rules), `program/` (Pinocchio glue and the two loader CPIs), `cli/` (signer and tests).

Not audited. MIT.

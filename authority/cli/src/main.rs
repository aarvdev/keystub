//! `ksauth`: the owner's side of Keystub Authority.
//!
//! The Falcon-512 key comes from the wallet's existing seed (the same
//! derivation as Keystub Lifeboat), so there is nothing new to back up.
//! Every command prints one JSON line, so scripts and the rehearsal can call it.
//!
//! ```text
//! ksauth pubkey        --seed <hex>
//! ksauth sign-arm      --seed <hex> --guard <b58> --program <b58> --delay <slots>
//! ksauth sign-upgrade  --seed <hex> --guard <b58> --program <b58> --nonce <n> --buffer <b58> --buffer-hash <hex> --spill <b58>
//! ksauth sign-cancel   --seed <hex> --guard <b58> --nonce <n>
//! ksauth hash-buffer   --file <path>      (SHA-256 of a buffer's program bytes, as the program computes it)
//! ```

use keystub_authority_core as kac;
use lifeboat_sdk::PqKeys;
use std::collections::HashMap;

const AUTHORITY_PROGRAM: &str = "KSasTCXdz9HD8QXPXij5eQkAy41B4fQUMQihWoe4kgd";

fn b58(s: &str) -> [u8; 32] {
    let v = bs58::decode(s).into_vec().unwrap_or_else(|_| fail(&format!("bad base58: {s}")));
    v.try_into().unwrap_or_else(|_| fail(&format!("not 32 bytes: {s}")))
}

fn fail(m: &str) -> ! {
    eprintln!("{m}");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { fail("usage: ksauth <pubkey|sign-arm|sign-upgrade|sign-cancel|hash-buffer> ...") };
    let mut opt: HashMap<String, String> = HashMap::new();
    let mut i = 1;
    while i + 1 < args.len() {
        opt.insert(args[i].trim_start_matches("--").to_string(), args[i + 1].clone());
        i += 2;
    }
    let get = |k: &str| opt.get(k).cloned().unwrap_or_else(|| fail(&format!("missing --{k}")));
    let program_id = b58(&std::env::var("KSAUTH_PROGRAM").unwrap_or_else(|_| AUTHORITY_PROGRAM.into()));

    if cmd == "hash-buffer" {
        let bytes = std::fs::read(get("file")).unwrap_or_else(|e| fail(&e.to_string()));
        println!("{{\"hash\":\"{}\"}}", hex::encode(kac::sha256(&[&bytes])));
        return;
    }

    let seed = hex::decode(get("seed")).unwrap_or_else(|_| fail("seed must be hex"));
    let keys = PqKeys::from_seed(&seed);
    match cmd.as_str() {
        "pubkey" => println!("{{\"falcon_pubkey\":\"{}\"}}", hex::encode(keys.falcon_pubkey())),
        "sign-arm" => {
            let pk_hash = kac::sha256(&[keys.falcon_pubkey()]);
            let delay: u64 = get("delay").parse().unwrap_or_else(|_| fail("bad --delay"));
            let msg = kac::arm_message(&program_id, &b58(&get("guard")), &b58(&get("program")), &pk_hash, delay);
            println!("{{\"signature\":\"{}\"}}", hex::encode(keys.sign_falcon(&msg)));
        }
        "sign-upgrade" => {
            let nonce: u64 = get("nonce").parse().unwrap_or_else(|_| fail("bad --nonce"));
            let h: [u8; 32] = hex::decode(get("buffer-hash")).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| fail("bad --buffer-hash"));
            let msg = kac::upgrade_message(&program_id, &b58(&get("guard")), &b58(&get("program")), nonce, &b58(&get("buffer")), &h, &b58(&get("spill")));
            println!("{{\"signature\":\"{}\"}}", hex::encode(keys.sign_falcon(&msg)));
        }
        "sign-cancel" => {
            let nonce: u64 = get("nonce").parse().unwrap_or_else(|_| fail("bad --nonce"));
            let msg = kac::cancel_message(&program_id, &b58(&get("guard")), nonce);
            println!("{{\"signature\":\"{}\"}}", hex::encode(keys.sign_falcon(&msg)));
        }
        _ => fail("unknown command"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kac::{Guard, guard};

    fn fresh_guard(keys: &PqKeys, delay: u64) -> Vec<u8> {
        let mut d = vec![0u8; guard::LEN];
        kac::init_guard(&mut d, 254, &[7; 32], &[8; 32], delay, keys.falcon_pubkey()).unwrap();
        d
    }

    const PROG: [u8; 32] = [1; 32];
    const GUARD: [u8; 32] = [2; 32];

    fn arm(keys: &PqKeys, d: &mut [u8]) {
        let msg = kac::arm_message(&PROG, &GUARD, &[7; 32], &kac::sha256(&[keys.falcon_pubkey()]), Guard::load(d).unwrap().delay());
        kac::arm(d, &PROG, &GUARD, &keys.sign_falcon(&msg)).unwrap();
    }

    fn proposal<'a>(keys: &PqKeys, d: &[u8], buffer: &'a [u8; 32], auth: Option<&'a [u8; 32]>, hash: [u8; 32], sig: &'a mut Vec<u8>, slot: u64) -> kac::Proposal<'a> {
        let g = Guard::load(d).unwrap();
        let msg = kac::upgrade_message(&PROG, &GUARD, g.target(), g.nonce(), buffer, &hash, &[9; 32]);
        *sig = keys.sign_falcon(&msg).to_vec();
        kac::Proposal { buffer, buffer_authority: auth, buffer_hash: hash, spill: &[9; 32], slot, signature: sig }
    }

    #[test]
    fn full_lifecycle_and_every_rejection() {
        let owner = PqKeys::from_seed(&[42u8; 64]);
        let attacker = PqKeys::from_seed(&[66u8; 64]);
        let mut d = fresh_guard(&owner, 100);
        assert_eq!(kac::init_guard(&mut d, 1, &[7; 32], &[8; 32], 0, owner.falcon_pubkey()), Err(kac::AuthError::AlreadyInitialized));

        // attacker cannot arm with their own key
        let msg = kac::arm_message(&PROG, &GUARD, &[7; 32], &kac::sha256(&[owner.falcon_pubkey()]), 100);
        assert_eq!(kac::arm(&mut d, &PROG, &GUARD, &attacker.sign_falcon(&msg)), Err(kac::AuthError::BadSignature));
        arm(&owner, &mut d);
        assert_eq!(Guard::load(&d).unwrap().state(), guard::STATE_ARMED);

        let buffer = [5u8; 32];
        let hash = kac::sha256(&[b"new program bytes"]);
        let mut sig = vec![];

        // buffer not held by the guard
        let p = proposal(&owner, &d, &buffer, Some(&[3; 32]), hash, &mut sig, 1000);
        assert_eq!(kac::propose(&mut d, &PROG, &GUARD, &p), Err(kac::AuthError::BufferNotHeldByGuard));
        // attacker's Falcon signature
        let mut asig = vec![];
        let mut p = proposal(&owner, &d, &buffer, Some(&GUARD), hash, &mut asig, 1000);
        let forged = attacker.sign_falcon(&kac::upgrade_message(&PROG, &GUARD, &[7; 32], 0, &buffer, &hash, &[9; 32]));
        p.signature = &forged;
        assert_eq!(kac::propose(&mut d, &PROG, &GUARD, &p), Err(kac::AuthError::BadSignature));
        // owner signed different bytes than the buffer holds
        let mut s2 = vec![];
        let mut p = proposal(&owner, &d, &buffer, Some(&GUARD), hash, &mut s2, 1000);
        p.buffer_hash = kac::sha256(&[b"swapped bytes"]);
        assert_eq!(kac::propose(&mut d, &PROG, &GUARD, &p), Err(kac::AuthError::BadSignature));

        // good proposal, then delay
        let p = proposal(&owner, &d, &buffer, Some(&GUARD), hash, &mut sig, 1000);
        let replay = p.signature.to_vec();
        kac::propose(&mut d, &PROG, &GUARD, &p).unwrap();
        assert_eq!(Guard::load(&d).unwrap().eta(), 1100);
        assert_eq!(kac::execute(&mut d, &buffer, &[9; 32], 1099), Err(kac::AuthError::TooEarly));
        assert_eq!(kac::execute(&mut d, &[6; 32], &[9; 32], 1100), Err(kac::AuthError::BufferMismatch));
        kac::execute(&mut d, &buffer, &[9; 32], 1100).unwrap();
        assert_eq!(kac::execute(&mut d, &buffer, &[9; 32], 1200), Err(kac::AuthError::NoPendingUpgrade));

        // the same approval cannot be replayed (nonce moved on)
        let p = kac::Proposal { buffer: &buffer, buffer_authority: Some(&GUARD), buffer_hash: hash, spill: &[9; 32], slot: 2000, signature: &replay };
        assert_eq!(kac::propose(&mut d, &PROG, &GUARD, &p), Err(kac::AuthError::BadSignature));

        // cancel
        let p = proposal(&owner, &d, &buffer, Some(&GUARD), hash, &mut sig, 3000);
        kac::propose(&mut d, &PROG, &GUARD, &p).unwrap();
        let n = Guard::load(&d).unwrap().nonce();
        let bad = attacker.sign_falcon(&kac::cancel_message(&PROG, &GUARD, n));
        assert_eq!(kac::cancel(&mut d, &PROG, &GUARD, &bad), Err(kac::AuthError::BadSignature));
        kac::cancel(&mut d, &PROG, &GUARD, &owner.sign_falcon(&kac::cancel_message(&PROG, &GUARD, n))).unwrap();
        assert_eq!(Guard::load(&d).unwrap().state(), guard::STATE_ARMED);
    }
}

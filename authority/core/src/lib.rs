//! # Keystub Authority core
//!
//! A post-quantum upgrade authority for any Solana program.
//!
//! Today almost every program on Solana can have its code replaced by
//! whoever holds its upgrade authority, and that authority is an Ed25519
//! key (alone, or as members of a multisig). The day Ed25519 signatures can
//! be forged, an attacker swaps the code and drains everything the program
//! controls, including PDAs, because PDAs are only as safe as the code that
//! signs for them.
//!
//! Keystub Authority moves the upgrade authority into a program-derived
//! "guard" account that has no private key at all. The guard signs a code
//! upgrade only after a Falcon-512 (FN-DSA, lattice-based, post-quantum)
//! signature from the owner approves that exact binary, and only after a
//! public delay. No Ed25519 signature can upgrade, close or re-key the
//! program once the guard is armed.
//!
//! This crate is `no_std` and holds every decision, so the bytes a client
//! signs are the bytes the program checks, and the rules are unit tested
//! off chain.
#![no_std]

use sha2::{Digest, Sha256};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature};

pub const FALCON_PUBKEY: usize = solana_falcon512::FALCON_512_PUBKEY_LEN; // 897
pub const FALCON_SIGNATURE: usize = solana_falcon512::FALCON_512_SIGNATURE_LEN; // 666
pub const FALCON_PREPARED: usize = solana_falcon512::FALCON_512_PREPARED_PUBKEY_LEN; // 1024

/// The BPF upgradeable loader.
pub const LOADER: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

// ───────────────────────── errors ─────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AuthError {
    InvalidAccount = 1,
    AlreadyInitialized = 2,
    InvalidEncoding = 3,
    BadSignature = 4,
    NotArmed = 5,
    AlreadyArmed = 6,
    NotUpgradeAuthority = 7,
    NoPendingUpgrade = 8,
    UpgradePending = 9,
    TooEarly = 10,
    BufferMismatch = 11,
    BufferNotHeldByGuard = 12,
    BufferHashMismatch = 13,
    NotUpgradeable = 14,
}

impl AuthError {
    pub fn code(self) -> u32 {
        0x4B53_0000 | self as u32 // "KS" prefix makes errors easy to spot in logs
    }
}

pub type Result<T> = core::result::Result<T, AuthError>;

// ───────────────────────── signed messages ─────────────────────────

pub const ARM_TAG: &[u8] = b"KEYSTUB-AUTHORITY/v1/arm";
pub const UPGRADE_TAG: &[u8] = b"KEYSTUB-AUTHORITY/v1/upgrade";
pub const CANCEL_TAG: &[u8] = b"KEYSTUB-AUTHORITY/v1/cancel";

/// Signed once by the Falcon key when the guard takes over: proves the owner
/// holds that key and binds it to this guard, this program and this delay.
pub fn arm_message(
    authority_program: &[u8; 32],
    guard: &[u8; 32],
    target_program: &[u8; 32],
    falcon_pubkey_hash: &[u8; 32],
    delay_slots: u64,
) -> [u8; 32] {
    sha256(&[ARM_TAG, authority_program, guard, target_program, falcon_pubkey_hash, &delay_slots.to_le_bytes()])
}

/// Approves one exact binary (`buffer_hash` = SHA-256 of the buffer's program
/// bytes) for one upgrade. `nonce` makes every approval single use.
pub fn upgrade_message(
    authority_program: &[u8; 32],
    guard: &[u8; 32],
    target_program: &[u8; 32],
    nonce: u64,
    buffer: &[u8; 32],
    buffer_hash: &[u8; 32],
    spill: &[u8; 32],
) -> [u8; 32] {
    sha256(&[UPGRADE_TAG, authority_program, guard, target_program, &nonce.to_le_bytes(), buffer, buffer_hash, spill])
}

pub fn cancel_message(authority_program: &[u8; 32], guard: &[u8; 32], nonce: u64) -> [u8; 32] {
    sha256(&[CANCEL_TAG, authority_program, guard, &nonce.to_le_bytes()])
}

// ───────────────────────── guard account ─────────────────────────

pub mod guard {
    pub const SEED: &[u8] = b"guard";
    pub const DISCRIMINATOR: [u8; 8] = *b"KSAUTH01";
    pub const VERSION: u8 = 1;

    pub const STATE_UNARMED: u8 = 0;
    pub const STATE_ARMED: u8 = 1;
    pub const STATE_PENDING: u8 = 2;

    pub const OFF_VERSION: usize = 8;
    pub const OFF_BUMP: usize = 9;
    pub const OFF_STATE: usize = 10;
    pub const OFF_TARGET: usize = 16;
    pub const OFF_PROGRAMDATA: usize = 48;
    pub const OFF_NONCE: usize = 80;
    pub const OFF_DELAY: usize = 88;
    pub const OFF_BUFFER: usize = 96;
    pub const OFF_BUFFER_HASH: usize = 128;
    pub const OFF_SPILL: usize = 160;
    pub const OFF_ETA: usize = 192;
    pub const OFF_PUBKEY_HASH: usize = 200;
    pub const OFF_FALCON: usize = 232;
    pub const LEN: usize = OFF_FALCON + super::FALCON_PREPARED; // 1256
}

fn rd32(d: &[u8], o: usize) -> &[u8; 32] {
    d[o..o + 32].try_into().unwrap()
}
fn rd64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}
fn wr64(d: &mut [u8], o: usize, v: u64) {
    d[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Read-only view of a guard account.
pub struct Guard<'a>(&'a [u8]);

impl<'a> Guard<'a> {
    pub fn load(d: &'a [u8]) -> Result<Self> {
        if d.len() != guard::LEN || d[..8] != guard::DISCRIMINATOR || d[guard::OFF_VERSION] != guard::VERSION {
            return Err(AuthError::InvalidAccount);
        }
        Ok(Self(d))
    }
    pub fn bump(&self) -> u8 { self.0[guard::OFF_BUMP] }
    pub fn state(&self) -> u8 { self.0[guard::OFF_STATE] }
    pub fn target(&self) -> &[u8; 32] { rd32(self.0, guard::OFF_TARGET) }
    pub fn programdata(&self) -> &[u8; 32] { rd32(self.0, guard::OFF_PROGRAMDATA) }
    pub fn nonce(&self) -> u64 { rd64(self.0, guard::OFF_NONCE) }
    pub fn delay(&self) -> u64 { rd64(self.0, guard::OFF_DELAY) }
    pub fn buffer(&self) -> &[u8; 32] { rd32(self.0, guard::OFF_BUFFER) }
    pub fn buffer_hash(&self) -> &[u8; 32] { rd32(self.0, guard::OFF_BUFFER_HASH) }
    pub fn spill(&self) -> &[u8; 32] { rd32(self.0, guard::OFF_SPILL) }
    pub fn eta(&self) -> u64 { rd64(self.0, guard::OFF_ETA) }
    pub fn pubkey_hash(&self) -> &[u8; 32] { rd32(self.0, guard::OFF_PUBKEY_HASH) }
    pub fn falcon_prepared(&self) -> &[u8] { &self.0[guard::OFF_FALCON..guard::OFF_FALCON + FALCON_PREPARED] }
}

// ───────────────────────── loader account parsing ─────────────────────────

/// Upgrade authority stored in a ProgramData account: `Ok(None)` if the
/// program is immutable.
pub fn programdata_authority(d: &[u8]) -> Result<Option<&[u8; 32]>> {
    if d.len() < 45 || u32::from_le_bytes(d[..4].try_into().unwrap()) != 3 {
        return Err(AuthError::NotUpgradeable);
    }
    Ok(if d[12] == 1 { Some(rd32(d, 13)) } else { None })
}

/// ProgramData address stored in a Program account.
pub fn program_programdata(d: &[u8]) -> Result<&[u8; 32]> {
    if d.len() < 36 || u32::from_le_bytes(d[..4].try_into().unwrap()) != 2 {
        return Err(AuthError::NotUpgradeable);
    }
    Ok(rd32(d, 4))
}

/// Buffer authority, and the program bytes the buffer holds.
pub fn buffer_parts(d: &[u8]) -> Result<(Option<&[u8; 32]>, &[u8])> {
    if d.len() < 37 || u32::from_le_bytes(d[..4].try_into().unwrap()) != 1 {
        return Err(AuthError::BufferMismatch);
    }
    let auth = if d[4] == 1 { Some(rd32(d, 5)) } else { None };
    Ok((auth, &d[37..]))
}

// ───────────────────────── rules ─────────────────────────

/// InitGuard: write a fresh guard. The caller has already checked that the
/// program's current upgrade authority signed. The Falcon key is decoded and
/// put in NTT form once, here, so each later verify is cheap.
pub fn init_guard(
    d: &mut [u8],
    bump: u8,
    target_program: &[u8; 32],
    programdata: &[u8; 32],
    delay_slots: u64,
    falcon_pubkey: &[u8],
) -> Result<()> {
    if d.len() != guard::LEN {
        return Err(AuthError::InvalidAccount);
    }
    if d[..8] == guard::DISCRIMINATOR {
        return Err(AuthError::AlreadyInitialized);
    }
    let pk = Falcon512Pubkey::<false>::try_from(falcon_pubkey).map_err(|_| AuthError::InvalidEncoding)?;
    let prepared = pk.try_prepare_pubkey().map_err(|_| AuthError::InvalidEncoding)?;
    d.fill(0);
    d[..8].copy_from_slice(&guard::DISCRIMINATOR);
    d[guard::OFF_VERSION] = guard::VERSION;
    d[guard::OFF_BUMP] = bump;
    d[guard::OFF_STATE] = guard::STATE_UNARMED;
    d[guard::OFF_TARGET..guard::OFF_TARGET + 32].copy_from_slice(target_program);
    d[guard::OFF_PROGRAMDATA..guard::OFF_PROGRAMDATA + 32].copy_from_slice(programdata);
    wr64(d, guard::OFF_DELAY, delay_slots);
    d[guard::OFF_PUBKEY_HASH..guard::OFF_PUBKEY_HASH + 32].copy_from_slice(&sha256(&[falcon_pubkey]));
    let bytes = prepared.as_bytes();
    let bytes: &[u8] = bytes.as_ref();
    d[guard::OFF_FALCON..guard::OFF_FALCON + FALCON_PREPARED].copy_from_slice(bytes);
    Ok(())
}

fn verify(d: &[u8], message: &[u8; 32], signature: &[u8]) -> Result<()> {
    let g = Guard::load(d)?;
    let prepared = Falcon512PreparedPubkey::<false>::try_from_slice(g.falcon_prepared()).map_err(|_| AuthError::InvalidAccount)?;
    let sig = Falcon512Signature::try_from_slice(signature).map_err(|_| AuthError::InvalidEncoding)?;
    if sig.verify_with_prepared(message, prepared) { Ok(()) } else { Err(AuthError::BadSignature) }
}

/// Arm: the Falcon key proves possession; afterwards the guard is the only
/// upgrade authority. The caller performs the loader's SetAuthorityChecked.
pub fn arm(d: &mut [u8], authority_program: &[u8; 32], guard_addr: &[u8; 32], signature: &[u8]) -> Result<()> {
    let g = Guard::load(d)?;
    if g.state() != guard::STATE_UNARMED {
        return Err(AuthError::AlreadyArmed);
    }
    let msg = arm_message(authority_program, guard_addr, g.target(), g.pubkey_hash(), g.delay());
    verify(d, &msg, signature)?;
    d[guard::OFF_STATE] = guard::STATE_ARMED;
    Ok(())
}

pub struct Proposal<'a> {
    pub buffer: &'a [u8; 32],
    pub buffer_authority: Option<&'a [u8; 32]>,
    pub buffer_hash: [u8; 32],
    pub spill: &'a [u8; 32],
    pub slot: u64,
    pub signature: &'a [u8],
}

/// ProposeUpgrade: the Falcon key approves the exact bytes in `buffer`. The
/// buffer must already be held by the guard, so nobody can change it before
/// the upgrade runs.
pub fn propose(d: &mut [u8], authority_program: &[u8; 32], guard_addr: &[u8; 32], p: &Proposal) -> Result<()> {
    let g = Guard::load(d)?;
    match g.state() {
        guard::STATE_ARMED => {}
        guard::STATE_PENDING => return Err(AuthError::UpgradePending),
        _ => return Err(AuthError::NotArmed),
    }
    if p.buffer_authority != Some(guard_addr) {
        return Err(AuthError::BufferNotHeldByGuard);
    }
    let nonce = g.nonce();
    let eta = p.slot.saturating_add(g.delay());
    let msg = upgrade_message(authority_program, guard_addr, g.target(), nonce, p.buffer, &p.buffer_hash, p.spill);
    verify(d, &msg, p.signature)?;
    wr64(d, guard::OFF_NONCE, nonce + 1);
    d[guard::OFF_BUFFER..guard::OFF_BUFFER + 32].copy_from_slice(p.buffer);
    d[guard::OFF_BUFFER_HASH..guard::OFF_BUFFER_HASH + 32].copy_from_slice(&p.buffer_hash);
    d[guard::OFF_SPILL..guard::OFF_SPILL + 32].copy_from_slice(p.spill);
    wr64(d, guard::OFF_ETA, eta);
    d[guard::OFF_STATE] = guard::STATE_PENDING;
    Ok(())
}

/// ExecuteUpgrade: anyone may run an approved upgrade once its delay has
/// passed. Returns the pending buffer and spill to pass to the loader.
pub fn execute(d: &mut [u8], buffer: &[u8; 32], spill: &[u8; 32], slot: u64) -> Result<()> {
    let g = Guard::load(d)?;
    if g.state() != guard::STATE_PENDING {
        return Err(AuthError::NoPendingUpgrade);
    }
    if slot < g.eta() {
        return Err(AuthError::TooEarly);
    }
    if g.buffer() != buffer || g.spill() != spill {
        return Err(AuthError::BufferMismatch);
    }
    d[guard::OFF_STATE] = guard::STATE_ARMED;
    d[guard::OFF_BUFFER..guard::OFF_ETA + 8].fill(0);
    Ok(())
}

/// Cancel: the Falcon key withdraws a pending approval.
pub fn cancel(d: &mut [u8], authority_program: &[u8; 32], guard_addr: &[u8; 32], signature: &[u8]) -> Result<()> {
    let g = Guard::load(d)?;
    if g.state() != guard::STATE_PENDING {
        return Err(AuthError::NoPendingUpgrade);
    }
    let nonce = g.nonce();
    let msg = cancel_message(authority_program, guard_addr, nonce);
    verify(d, &msg, signature)?;
    wr64(d, guard::OFF_NONCE, nonce + 1);
    d[guard::OFF_STATE] = guard::STATE_ARMED;
    d[guard::OFF_BUFFER..guard::OFF_ETA + 8].fill(0);
    Ok(())
}

// ───────────────────────── instruction data ─────────────────────────

pub mod ix {
    pub const INIT_GUARD: u8 = 0;
    pub const ARM: u8 = 1;
    pub const PROPOSE: u8 = 2;
    pub const EXECUTE: u8 = 3;
    pub const CANCEL: u8 = 4;
}

/// InitGuard data after the tag: delay_slots (u64 LE) || falcon pubkey (897).
pub fn parse_init(data: &[u8]) -> Result<(u64, &[u8])> {
    if data.len() != 8 + FALCON_PUBKEY {
        return Err(AuthError::InvalidEncoding);
    }
    Ok((u64::from_le_bytes(data[..8].try_into().unwrap()), &data[8..]))
}

/// Arm / Cancel data after the tag: Falcon signature (666).
pub fn parse_sig(data: &[u8]) -> Result<&[u8]> {
    if data.len() != FALCON_SIGNATURE {
        return Err(AuthError::InvalidEncoding);
    }
    Ok(data)
}

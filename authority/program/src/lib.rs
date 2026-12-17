//! # Keystub Authority program
//!
//! Thin glue between Solana accounts and [`keystub_authority_core`]: every
//! decision is made by the core crate's rules. This file checks addresses,
//! owners and signers, creates the guard, hashes buffers with the SHA-256
//! syscall, and makes the two loader calls the guard signs for:
//! `SetAuthorityChecked` (once, when armed) and `Upgrade` (each approved
//! upgrade).
//!
//! Instructions (tag byte first):
//!
//! | # | Name | Accounts | Data |
//! |---|------|----------|------|
//! | 0 | InitGuard | payer (s,w), upgrade authority (s), guard (w), program, programdata, system | delay u64, Falcon pubkey 897 B |
//! | 1 | Arm | upgrade authority (s), guard (w), programdata (w), loader | Falcon signature 666 B |
//! | 2 | ProposeUpgrade | guard (w), buffer, spill | Falcon signature 666 B |
//! | 3 | ExecuteUpgrade | guard (w), programdata (w), program (w), buffer (w), spill (w), rent, clock, loader | none |
//! | 4 | Cancel | guard (w) | Falcon signature 666 B |
//!
//! Compute: Falcon-512 verification against the prepared key stored in the
//! guard is about 175K CU (Blueshift's measurement). Hashing a buffer costs
//! about half a CU per byte.
#![no_std]

use core::slice::from_ref;

use keystub_authority_core::{self as kac, AuthError, guard, ix};
use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Seed, Signer, invoke_signed},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{Sysvar, clock::Clock},
};
use pinocchio_system::create_program_account_with_minimum_balance_signed;

pub const ID: Address = Address::from_str_const("KSasTCXdz9HD8QXPXij5eQkAy41B4fQUMQihWoe4kgd");
const LOADER: Address = Address::new_from_array(kac::LOADER);

pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

fn err(e: AuthError) -> ProgramError {
    ProgramError::Custom(e.code())
}

pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if program_id != &ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let Some((tag, rest)) = data.split_first() else {
        return Err(ProgramError::InvalidInstructionData);
    };
    match *tag {
        ix::INIT_GUARD => init_guard(accounts, rest),
        ix::ARM => arm(accounts, rest),
        ix::PROPOSE => propose(accounts, rest),
        ix::EXECUTE => execute(accounts),
        ix::CANCEL => cancel(accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Programdata address for `program`, checked against the program account.
fn check_program(program: &AccountView, programdata: &AccountView) -> ProgramResult {
    if !program.owned_by(&LOADER) || !programdata.owned_by(&LOADER) {
        return Err(err(AuthError::NotUpgradeable));
    }
    let pd = program.try_borrow()?;
    if kac::program_programdata(&pd).map_err(err)? != programdata.address().as_array() {
        return Err(err(AuthError::InvalidAccount));
    }
    Ok(())
}

fn guard_address(target: &[u8; 32], guard_acc: &AccountView) -> Result<u8, ProgramError> {
    let (address, bump) = Address::find_program_address(&[guard::SEED, target], &ID);
    if guard_acc.address() != &address {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(bump)
}

/// InitGuard: create `["guard", program]` holding the owner's Falcon key.
/// Only the program's current upgrade authority can do this, so nobody can
/// squat the guard address of someone else's program.
#[inline(never)]
fn init_guard(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, authority, guard_acc, program, programdata, _system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !authority.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_program(program, programdata)?;
    {
        let pd = programdata.try_borrow()?;
        if kac::programdata_authority(&pd).map_err(err)? != Some(authority.address().as_array()) {
            return Err(err(AuthError::NotUpgradeAuthority));
        }
    }
    let (delay, falcon_pubkey) = kac::parse_init(data).map_err(err)?;
    let target = *program.address().as_array();
    let bump = guard_address(&target, guard_acc)?;
    let seeds = [Seed::from(guard::SEED), Seed::from(&target), Seed::from(from_ref(&bump))];
    create_program_account_with_minimum_balance_signed(guard_acc, guard::LEN, &ID, payer, None, &[Signer::from(&seeds)])?;
    let mut d = guard_acc.try_borrow_mut()?;
    kac::init_guard(&mut d, bump, &target, programdata.address().as_array(), delay, falcon_pubkey).map_err(err)
}

/// Arm: Falcon proof of possession, then hand the upgrade authority to the
/// guard with the loader's SetAuthorityChecked (the guard co-signs, so the
/// loader itself confirms the new authority can sign).
#[inline(never)]
fn arm(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, guard_acc, programdata, _loader] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !guard_acc.owned_by(&ID) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let sig = kac::parse_sig(data).map_err(err)?;
    let guard_key = *guard_acc.address().as_array();
    let (bump, target) = {
        let mut d = guard_acc.try_borrow_mut()?;
        {
            let g = kac::Guard::load(&d).map_err(err)?;
            if g.programdata() != programdata.address().as_array() {
                return Err(err(AuthError::InvalidAccount));
            }
        }
        kac::arm(&mut d, ID.as_array(), &guard_key, sig).map_err(err)?;
        let g = kac::Guard::load(&d).map_err(err)?;
        (g.bump(), *g.target())
    };
    // SetAuthorityChecked = 7, bincode u32 tag.
    let ix_data = 7u32.to_le_bytes();
    let metas = [
        InstructionAccount::writable(programdata.address()),
        InstructionAccount::readonly_signer(authority.address()),
        InstructionAccount::readonly_signer(guard_acc.address()),
    ];
    let instruction = InstructionView { program_id: &LOADER, data: &ix_data, accounts: &metas };
    let seeds = [Seed::from(guard::SEED), Seed::from(&target), Seed::from(from_ref(&bump))];
    invoke_signed(&instruction, &[&*programdata, &*authority, &*guard_acc], &[Signer::from(&seeds)])
}

/// SHA-256 of a buffer's program bytes, with the syscall on chain.
fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    #[cfg(target_os = "solana")]
    {
        let mut out = [0u8; 32];
        let slices: [&[u8]; 1] = [bytes];
        // SAFETY: `slices` is an array of fat pointers, the layout the syscall reads.
        unsafe {
            pinocchio::syscalls::sol_sha256(slices.as_ptr() as *const u8, 1, out.as_mut_ptr());
        }
        out
    }
    #[cfg(not(target_os = "solana"))]
    {
        kac::sha256(&[bytes])
    }
}

/// ProposeUpgrade: the Falcon key approves the exact bytes in a buffer the
/// guard already holds. Starts the public delay.
#[inline(never)]
fn propose(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [guard_acc, buffer, spill] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !guard_acc.owned_by(&ID) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    if !buffer.owned_by(&LOADER) {
        return Err(err(AuthError::BufferMismatch));
    }
    let sig = kac::parse_sig(data).map_err(err)?;
    let guard_key = *guard_acc.address().as_array();
    let bd = buffer.try_borrow()?;
    let (buffer_authority, bytes) = kac::buffer_parts(&bd).map_err(err)?;
    let proposal = kac::Proposal {
        buffer: buffer.address().as_array(),
        buffer_authority,
        buffer_hash: hash_bytes(bytes),
        spill: spill.address().as_array(),
        slot: Clock::get()?.slot,
        signature: sig,
    };
    let mut d = guard_acc.try_borrow_mut()?;
    kac::propose(&mut d, ID.as_array(), &guard_key, &proposal).map_err(err)
}

/// ExecuteUpgrade: permissionless once the delay has passed. The guard signs
/// the loader's Upgrade for the approved buffer only.
#[inline(never)]
fn execute(accounts: &mut [AccountView]) -> ProgramResult {
    let [guard_acc, programdata, program, buffer, spill, rent, clock, _loader] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !guard_acc.owned_by(&ID) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    check_program(program, programdata)?;
    let (bump, target) = {
        let mut d = guard_acc.try_borrow_mut()?;
        {
            let g = kac::Guard::load(&d).map_err(err)?;
            if g.target() != program.address().as_array() || g.programdata() != programdata.address().as_array() {
                return Err(err(AuthError::InvalidAccount));
            }
        }
        kac::execute(&mut d, buffer.address().as_array(), spill.address().as_array(), Clock::get()?.slot).map_err(err)?;
        let g = kac::Guard::load(&d).map_err(err)?;
        (g.bump(), *g.target())
    };
    // Upgrade = 3, bincode u32 tag.
    let ix_data = 3u32.to_le_bytes();
    let metas = [
        InstructionAccount::writable(programdata.address()),
        InstructionAccount::writable(program.address()),
        InstructionAccount::writable(buffer.address()),
        InstructionAccount::writable(spill.address()),
        InstructionAccount::readonly(rent.address()),
        InstructionAccount::readonly(clock.address()),
        InstructionAccount::readonly_signer(guard_acc.address()),
    ];
    let instruction = InstructionView { program_id: &LOADER, data: &ix_data, accounts: &metas };
    let seeds = [Seed::from(guard::SEED), Seed::from(&target), Seed::from(from_ref(&bump))];
    invoke_signed(
        &instruction,
        &[&*programdata, &*program, &*buffer, &*spill, &*rent, &*clock, &*guard_acc],
        &[Signer::from(&seeds)],
    )
}

/// Cancel: the Falcon key withdraws a pending approval.
#[inline(never)]
fn cancel(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [guard_acc] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !guard_acc.owned_by(&ID) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let sig = kac::parse_sig(data).map_err(err)?;
    let guard_key = *guard_acc.address().as_array();
    let mut d = guard_acc.try_borrow_mut()?;
    kac::cancel(&mut d, ID.as_array(), &guard_key, sig).map_err(err)
}

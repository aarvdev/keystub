// Client for Keystub Authority: instruction builders plus the owner's
// Falcon-512 signer (the `ksauth` binary built from ../authority).

import { PublicKey, SystemProgram, TransactionInstruction, SYSVAR_CLOCK_PUBKEY, SYSVAR_RENT_PUBKEY } from "@solana/web3.js";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { LOADER, programDataAddress } from "./fork.ts";

export const AUTHORITY_ID = new PublicKey("KSasTCXdz9HD8QXPXij5eQkAy41B4fQUMQihWoe4kgd");
export const AUTHORITY_SO = fileURLToPath(new URL("../../authority/target/deploy/keystub_authority.so", import.meta.url));
const KSAUTH = fileURLToPath(new URL("../../authority/target/release/ksauth", import.meta.url));

export const guardAddress = (program: PublicKey) => PublicKey.findProgramAddressSync([Buffer.from("guard"), program.toBytes()], AUTHORITY_ID)[0];

const u64 = (n: number | bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const w = (pubkey: PublicKey, isSigner = false) => ({ pubkey, isSigner, isWritable: true });
const r = (pubkey: PublicKey, isSigner = false) => ({ pubkey, isSigner, isWritable: false });

/** A Falcon-512 key derived from a wallet seed (same derivation as Keystub Lifeboat). */
export class FalconOwner {
  private seedHex: string;
  constructor(seedHex: string) { this.seedHex = seedHex; }
  private run(args: string[]) {
    return JSON.parse(execFileSync(KSAUTH, [...args, "--seed", this.seedHex], { encoding: "utf8" }));
  }
  pubkey(): Buffer { return Buffer.from(this.run(["pubkey"]).falcon_pubkey, "hex"); }
  signArm(guard: PublicKey, program: PublicKey, delay: number): Buffer {
    return Buffer.from(this.run(["sign-arm", "--guard", guard.toBase58(), "--program", program.toBase58(), "--delay", String(delay)]).signature, "hex");
  }
  signUpgrade(guard: PublicKey, program: PublicKey, nonce: bigint, buffer: PublicKey, bufferHash: Buffer, spill: PublicKey): Buffer {
    return Buffer.from(this.run(["sign-upgrade", "--guard", guard.toBase58(), "--program", program.toBase58(), "--nonce", String(nonce), "--buffer", buffer.toBase58(), "--buffer-hash", bufferHash.toString("hex"), "--spill", spill.toBase58()]).signature, "hex");
  }
  signCancel(guard: PublicKey, nonce: bigint): Buffer {
    return Buffer.from(this.run(["sign-cancel", "--guard", guard.toBase58(), "--nonce", String(nonce)]).signature, "hex");
  }
}

export const bufferHash = (bufferData: Buffer) => createHash("sha256").update(bufferData.subarray(37)).digest();

export const ks = {
  initGuard: (authority: PublicKey, program: PublicKey, delay: number, falconPubkey: Buffer) =>
    new TransactionInstruction({
      programId: AUTHORITY_ID,
      data: Buffer.concat([Buffer.from([0]), u64(delay), falconPubkey]),
      keys: [w(authority, true), r(authority, true), w(guardAddress(program)), r(program), r(programDataAddress(program)), r(SystemProgram.programId)],
    }),
  arm: (authority: PublicKey, program: PublicKey, sig: Buffer) =>
    new TransactionInstruction({
      programId: AUTHORITY_ID,
      data: Buffer.concat([Buffer.from([1]), sig]),
      keys: [r(authority, true), w(guardAddress(program)), w(programDataAddress(program)), r(LOADER)],
    }),
  propose: (program: PublicKey, buffer: PublicKey, spill: PublicKey, sig: Buffer) =>
    new TransactionInstruction({ programId: AUTHORITY_ID, data: Buffer.concat([Buffer.from([2]), sig]), keys: [w(guardAddress(program)), r(buffer), r(spill)] }),
  execute: (program: PublicKey, buffer: PublicKey, spill: PublicKey) =>
    new TransactionInstruction({
      programId: AUTHORITY_ID, data: Buffer.from([3]),
      keys: [w(guardAddress(program)), w(programDataAddress(program)), w(program), w(buffer), w(spill), r(SYSVAR_RENT_PUBKEY), r(SYSVAR_CLOCK_PUBKEY), r(LOADER)],
    }),
  cancel: (program: PublicKey, sig: Buffer) =>
    new TransactionInstruction({ programId: AUTHORITY_ID, data: Buffer.concat([Buffer.from([4]), sig]), keys: [w(guardAddress(program))] }),
};

/** Guard account fields the client needs. */
export function readGuard(data: Buffer) {
  return { state: data[10], nonce: data.readBigUInt64LE(80), delay: data.readBigUInt64LE(88), eta: data.readBigUInt64LE(192) };
}

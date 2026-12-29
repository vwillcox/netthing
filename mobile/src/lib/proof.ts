// Checks that whatever answers at a plain http:// address is the paired agent, before it gets the token.

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { uuid } from 'expo';

/** A fresh, unguessable nonce: a predictable one could be put to the real agent beforehand. */
export function newNonce(): string {
  // Browsers only have crypto.randomUUID (behind Expo's uuid) on https pages, but getRandomValues anywhere.
  if (globalThis.crypto?.getRandomValues) return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
  // Hermes has no crypto; this is the OS's secure random UUID (122 random bits), from Expo's core module.
  return uuid.v4().replace(/-/g, '');
}

/** What an agent holding `token` answers to `nonce`. */
export function expectedProof(token: string, nonce: string): string {
  return bytesToHex(hmac(sha256, utf8ToBytes(token), utf8ToBytes('netthing-proof:' + nonce)));
}

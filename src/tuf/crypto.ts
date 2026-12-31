/** ECDSA P-256 / SHA-256 keys and signatures (TUF's ecdsa-sha2-nistp256), on WebCrypto. */
import { canonical, type Json } from './canonical';

const ALG = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;
const enc = new TextEncoder();

export const toHex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
export const fromHex = (hex: string): Uint8Array<ArrayBuffer> => {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) throw new TypeError('Not lowercase hex.');
  return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
};

export async function sha256Hex(data: string | Uint8Array<ArrayBuffer>): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', typeof data === 'string' ? enc.encode(data) : data)));
}

export interface PublicKey {
  readonly keytype: 'ecdsa';
  readonly scheme: 'ecdsa-sha2-nistp256';
  readonly keyval: { readonly public: string };
}

export interface KeyPair {
  readonly keyid: string;
  readonly name: string;
  readonly publicKey: PublicKey;
  readonly cryptoPublic: CryptoKey;
  readonly cryptoPrivate: CryptoKey;
}

/** A key's id is the SHA-256 of the canonical JSON of its public part, as in the TUF reference implementation. */
export async function generateKey(name: string): Promise<KeyPair> {
  const pair = (await crypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const publicKey: PublicKey = { keytype: 'ecdsa', scheme: 'ecdsa-sha2-nistp256', keyval: { public: toHex(raw) } };
  const keyid = await sha256Hex(canonical(publicKey as unknown as Json));
  return { keyid, name, publicKey, cryptoPublic: pair.publicKey, cryptoPrivate: pair.privateKey };
}

export async function importPublic(pk: PublicKey): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', fromHex(pk.keyval.public), ALG, true, ['verify']);
}

export async function signCanonical(signed: Json, key: KeyPair): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.sign(SIGN, key.cryptoPrivate, enc.encode(canonical(signed)))));
}

export async function verifyCanonical(signed: Json, sigHex: string, key: CryptoKey): Promise<boolean> {
  let sig: Uint8Array<ArrayBuffer>;
  try {
    sig = fromHex(sigHex);
  } catch {
    return false;
  }
  if (sig.length !== 64) return false;
  return crypto.subtle.verify(SIGN, key, sig, enc.encode(canonical(signed)));
}

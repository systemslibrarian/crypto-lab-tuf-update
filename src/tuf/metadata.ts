/**
 * TUF metadata for the four top-level roles (TUF specification 1.0.37,
 * "Document formats"). Simplification, stated on the page: "expires" is an
 * integer hour on the lab's clock rather than an ISO 8601 time.
 */
import { canonical, type Json } from './canonical';
import { importPublic, sha256Hex, signCanonical, verifyCanonical, type KeyPair, type PublicKey } from './crypto';

export type Role = 'root' | 'targets' | 'snapshot' | 'timestamp';
export const ROLES: readonly Role[] = ['root', 'targets', 'snapshot', 'timestamp'];

export interface MetaFile { readonly version: number; readonly length: number; readonly hashes: { readonly sha256: string } }
export interface TargetFile { readonly length: number; readonly hashes: { readonly sha256: string }; readonly custom: { readonly version: string } }

export interface RootSigned {
  readonly _type: 'root';
  readonly spec_version: '1.0.0';
  readonly version: number;
  readonly expires: number;
  readonly consistent_snapshot: false;
  readonly keys: { readonly [keyid: string]: PublicKey };
  readonly roles: { readonly [R in Role]: { readonly keyids: readonly string[]; readonly threshold: number } };
}
export interface TargetsSigned { readonly _type: 'targets'; readonly spec_version: '1.0.0'; readonly version: number; readonly expires: number; readonly targets: { readonly [name: string]: TargetFile } }
export interface SnapshotSigned { readonly _type: 'snapshot'; readonly spec_version: '1.0.0'; readonly version: number; readonly expires: number; readonly meta: { readonly 'targets.json': MetaFile } }
export interface TimestampSigned { readonly _type: 'timestamp'; readonly spec_version: '1.0.0'; readonly version: number; readonly expires: number; readonly meta: { readonly 'snapshot.json': MetaFile } }
export type Signed = RootSigned | TargetsSigned | SnapshotSigned | TimestampSigned;

export interface Signature { readonly keyid: string; readonly sig: string }
export interface Envelope<T extends Signed = Signed> { readonly signed: T; readonly signatures: readonly Signature[] }

/** The bytes a client downloads: canonical JSON of the whole envelope. */
export const fileBytes = (env: Envelope): string => canonical(env as unknown as Json);
export const fileLength = (env: Envelope): number => new TextEncoder().encode(fileBytes(env)).length;
export const fileHash = (env: Envelope): Promise<string> => sha256Hex(fileBytes(env));
export const describe = async (env: Envelope): Promise<MetaFile> => ({ version: env.signed.version, length: fileLength(env), hashes: { sha256: await fileHash(env) } });

export async function sign<T extends Signed>(signed: T, keys: readonly KeyPair[]): Promise<Envelope<T>> {
  const signatures: Signature[] = [];
  for (const k of keys) signatures.push({ keyid: k.keyid, sig: await signCanonical(signed as unknown as Json, k) });
  return { signed, signatures };
}

export interface ThresholdResult { readonly valid: number; readonly threshold: number; readonly ok: boolean; readonly validKeyids: readonly string[] }

/**
 * Count valid signatures from distinct keys the root assigns to `role`
 * ("Each key may contribute only one signature"), and compare with the threshold.
 */
export async function checkThreshold(env: Envelope, root: RootSigned, role: Role): Promise<ThresholdResult> {
  const { keyids, threshold } = root.roles[role];
  const seen = new Set<string>();
  for (const s of env.signatures) {
    if (seen.has(s.keyid) || !keyids.includes(s.keyid)) continue;
    const pk = root.keys[s.keyid];
    if (!pk) continue;
    if (await verifyCanonical(env.signed as unknown as Json, s.sig, await importPublic(pk))) seen.add(s.keyid);
  }
  return { valid: seen.size, threshold, ok: seen.size >= threshold, validKeyids: [...seen] };
}

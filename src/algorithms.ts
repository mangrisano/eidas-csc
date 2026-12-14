import { createHash } from 'node:crypto';
import type { CmsHashAlgorithmName, SignatureAlgorithm, SignInput } from 'node-pades';
import { CscError } from './errors.js';

const HASH_OIDS: Record<CmsHashAlgorithmName, string> = {
    sha1: '1.3.14.3.2.26',
    sha256: '2.16.840.1.101.3.4.2.1',
    sha384: '2.16.840.1.101.3.4.2.2',
    sha512: '2.16.840.1.101.3.4.2.3',
    'sha3-256': '2.16.840.1.101.3.4.2.8',
    'sha3-384': '2.16.840.1.101.3.4.2.9',
    'sha3-512': '2.16.840.1.101.3.4.2.10',
    shake256: '2.16.840.1.101.3.4.2.12',
};

export function isPureEdDsaAlgorithm(sigAlg: SignatureAlgorithm): boolean {
    return sigAlg === 'ed25519' || sigAlg === 'ed448';
}

/**
 * Maps a `node-pades` hash algorithm name to its ASN.1 OID for CSC API v2 `hashAlgorithmOID`.
 */
export function hashAlgorithmToOid(hashAlgorithm: CmsHashAlgorithmName): string {
    const oid = HASH_OIDS[hashAlgorithm];
    if (!oid) {
        throw new CscError(`Unsupported hash algorithm "${String(hashAlgorithm)}" for CSC API v2`, {
            code: 'CSC_UNSUPPORTED_ALGORITHM',
        });
    }
    return oid;
}

/**
 * Recomputes the exact base64 payload expected in CSC API v2 `hashes[]` from `signedAttrsSetDer`.
 * Used to verify `PreparedCscBatchState` integrity before calling `signatures/signHash`.
 */
export function computeExpectedCscHashBase64(
    hashAlgorithm: CmsHashAlgorithmName,
    signatureAlgorithm: SignatureAlgorithm,
    signedAttrsSetDer: Buffer,
): string {
    if (isPureEdDsaAlgorithm(signatureAlgorithm)) {
        return signedAttrsSetDer.toString('base64');
    }
    const digest =
        hashAlgorithm === 'shake256'
            ? createHash('shake256', { outputLength: 64 }).update(signedAttrsSetDer).digest()
            : createHash(hashAlgorithm).update(signedAttrsSetDer).digest();
    return digest.toString('base64');
}

/**
 * Selects the exact payload bytes to base64-encode in CSC API v2 `hashes[]`:
 * - For RSA PKCS#1 v1.5, RSA-PSS, and ECDSA: the pre-computed `SignInput.digest`.
 * - For PureEdDSA (`ed25519`, `ed448`): the raw `SignInput.signedAttrsDer` (RFC 8419 signs the message directly).
 */
export function extractCscHashBase64(signInput: SignInput): string {
    const payload = isPureEdDsaAlgorithm(signInput.signatureAlgorithm)
        ? signInput.signedAttrsDer
        : signInput.digest;
    return payload.toString('base64');
}

/**
 * Extracts `signAlgo` OID and optional base64-encoded `signAlgoParams` DER from `node-pades` `SignInput`.
 */
export function extractCscSignAlgo(signInput: SignInput): {
    signAlgo: string;
    signAlgoParams?: string;
} {
    return {
        signAlgo: signInput.signatureAlgorithmOid,
        signAlgoParams: signInput.signatureAlgorithmParamsDer?.toString('base64'),
    };
}

/**
 * Single source of truth for CSC API v2 hash & algorithm parameters so `credentials/authorize`
 * and `signatures/signHash` always send identical `(hashes, hashAlgorithmOID, signAlgo, signAlgoParams)`.
 */
export function buildCscHashParams(signInput: SignInput): {
    hashBase64: string;
    hashAlgorithmOID?: string;
    signAlgo: string;
    signAlgoParams?: string;
} {
    const { signAlgo, signAlgoParams } = extractCscSignAlgo(signInput);
    const pureEd = isPureEdDsaAlgorithm(signInput.signatureAlgorithm);
    return {
        hashBase64: extractCscHashBase64(signInput),
        hashAlgorithmOID: pureEd ? undefined : hashAlgorithmToOid(signInput.hashAlgorithm),
        signAlgo,
        signAlgoParams,
    };
}

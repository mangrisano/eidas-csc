import type { CmsHashAlgorithmName, SignInput } from 'node-pades';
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
 * Selects the exact payload bytes to base64-encode in CSC API v2 `hash[]`:
 * - For RSA PKCS#1 v1.5, RSA-PSS, and ECDSA: the pre-computed `SignInput.digest`.
 * - For PureEdDSA (`ed25519`, `ed448`): the raw `SignInput.signedAttrsDer` (RFC 8419 signs the message directly).
 */
export function extractCscHashBase64(signInput: SignInput): string {
    const payload =
        signInput.signatureAlgorithm === 'ed25519' || signInput.signatureAlgorithm === 'ed448'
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

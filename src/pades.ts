import { createHash, randomBytes } from 'node:crypto';
import {
    finalizeSignature,
    PadesError,
    prepareSignature,
    verifyTimestampToken,
    type CmsHashAlgorithmName,
    type FinalizeSignatureOptions,
    type HashAlgorithmName,
    type PrepareSignatureOptions,
    type PrepareSignatureResult,
    type PreparedSignatureState,
    type SignatureAlgorithm,
    type Signer,
    type SignInput,
    type TsaClient,
} from 'node-pades';
import {
    buildCscHashParams,
    computeExpectedCscHashBase64,
    extractCscHashBase64,
    extractCscSignAlgo,
    hashAlgorithmToOid,
    isPureEdDsaAlgorithm,
} from './algorithms.js';
import { extractCredentialCertificates } from './client.js';
import { CscError } from './errors.js';
import type {
    CscCredentialsAuthorizeRequest,
    CscCredentialsAuthorizeResponse,
    CscCredentialsInfoRequest,
    CscCredentialsInfoResponse,
    CscSignaturesSignHashRequest,
    CscSignaturesSignHashResponse,
    CscSignaturesTimestampRequest,
    CscSignaturesTimestampResponse,
} from './types.js';

export {
    buildCscHashParams,
    computeExpectedCscHashBase64,
    extractCscHashBase64,
    extractCscSignAlgo,
    hashAlgorithmToOid,
};

export interface CscAuthorizationInput {
    credentialID: string;
    hashBase64: string;
    hashAlgorithmOID?: string;
    signInput: SignInput;
}

export interface CreateCscSignerOptions {
    /** CSC API v2 client instance */
    client: {
        credentialsInfo(req: CscCredentialsInfoRequest): Promise<CscCredentialsInfoResponse>;
        credentialsAuthorize(req: CscCredentialsAuthorizeRequest): Promise<CscCredentialsAuthorizeResponse>;
        signaturesSignHash(req: CscSignaturesSignHashRequest): Promise<CscSignaturesSignHashResponse>;
    };
    /** CSC credentialID to sign with */
    credentialID: string;
    /** Optional explicit signature algorithm override (inferred from certificate if omitted) */
    signatureAlgorithm?: SignatureAlgorithm;
    /** Optional RSA-PSS salt length in bytes */
    pssSaltLength?: number;
    /**
     * Static PIN / OTP / clientData for automatic `credentials/authorize` (e.g. QSeal / server-side signing).
     * Ignored when `authorize` callback or `sad` is provided.
     */
    pin?: string;
    otp?: string;
    description?: string;
    clientData?: string;
    /** Optional pre-obtained SAD (for SCAL1 or externally authorized flow) */
    sad?: string;
    /** Set true when `client` already carries an OAuth2 `scope=credential` Bearer token (omits `SAD` per CSC v2 §8.2) */
    useCredentialToken?: boolean;
    /** Optional custom callback to obtain a SAD (e.g. prompting user for OTP or exchanging OAuth2 code) */
    authorize?: (input: CscAuthorizationInput) => Promise<string>;
}

/** Per-document signing options for `prepareCscBatch()` (certificate is fetched automatically from CSC) */
export type CscBatchDocumentOptions = Omit<PrepareSignatureOptions, 'certificate'>;

export interface PrepareCscBatchDocument {
    /** Original PDF buffer */
    pdf: Buffer;
    /** Optional per-document PAdES prepare options */
    options?: CscBatchDocumentOptions;
}

export interface PrepareCscBatchOptions {
    /** CSC API v2 client instance */
    client: {
        credentialsInfo(req: CscCredentialsInfoRequest): Promise<CscCredentialsInfoResponse>;
    };
    /** CSC credentialID to sign with */
    credentialID: string;
    /** Default options applied to all documents in the batch (overridden by per-document options) */
    defaults?: CscBatchDocumentOptions;
}

/**
 * JSON-serializable batch state produced by `prepareCscBatch()` and consumed by `finalizeCscBatch()`.
 * Safe to store in Redis / SQL while waiting for user OTP / OAuth2 SCAL2 approval.
 */
export interface PreparedCscBatchState {
    readonly version: 1;
    readonly credentialID: string;
    readonly hashAlgorithm: CmsHashAlgorithmName;
    readonly hashAlgorithmOID?: string;
    readonly signAlgo: string;
    readonly signAlgoParams?: string;
    readonly hashesBase64: string[];
    /** Base64-encoded DER intermediate/root CA certificates returned by `credentials/info` */
    readonly certificateChainBase64: string[];
    readonly items: PreparedSignatureState[];
}

export interface PrepareCscBatchResult {
    /** Prepared PDFs with patched `/ByteRange` and zero-filled `/Contents` placeholders */
    preparedPdfs: Buffer[];
    /** JSON-serializable state to persist until `finalizeCscBatch()` */
    state: PreparedCscBatchState;
    /** Ready-to-send fields for `csc.credentialsAuthorize()` or OAuth2 SCAL2 authorization */
    authorizeRequest: {
        credentialID: string;
        numSignatures: number;
        hashes: string[];
        hashAlgorithmOID?: string;
    };
}

export type FinalizeCscBatchOptions = Omit<FinalizeSignatureOptions, 'signatureValue' | 'certificateChain'> & {
    /** CSC API v2 client instance (optional when `precomputedSignatures` is supplied for retry) */
    client?: {
        signaturesSignHash(req: CscSignaturesSignHashRequest): Promise<CscSignaturesSignHashResponse>;
    };
    /** Signature Activation Data (SAD) obtained from `credentials/authorize` (required unless `useCredentialToken` or `precomputedSignatures` is supplied) */
    sad?: string;
    /** Set true when `client` already carries an OAuth2 `scope=credential` Bearer token (omits `SAD` per CSC v2 §8.2) */
    useCredentialToken?: boolean;
    /**
     * Optional pre-obtained base64 signatures from an earlier `signatures/signHash` call
     * (e.g. recovered from `err.signatures` after a transient TSA/OCSP error) to retry PAdES finalization without re-consuming the SAD.
     */
    precomputedSignatures?: string[];
    /** Optional CSC `clientData` forwarded to `signatures/signHash` */
    clientData?: string;
    /** Optional extra certificate chain to append to the chain from `credentials/info` */
    extraCertificateChain?: Array<Buffer | string>;
};

function decodeStrictBase64(value: string, label: string): Buffer {
    const cleaned = value.replace(/\s+/g, '');
    if (cleaned.length === 0 || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
        throw new CscError(`${label} is not valid base64`, { code: 'CSC_INVALID_RESPONSE' });
    }
    const decoded = Buffer.from(cleaned, 'base64');
    if (decoded.length === 0 || decoded.toString('base64') !== cleaned) {
        throw new CscError(`${label} has invalid base64 encoding`, { code: 'CSC_INVALID_RESPONSE' });
    }
    return decoded;
}

function computeDigestBytes(alg: CmsHashAlgorithmName, data: Buffer): Buffer {
    if (alg === 'shake256') {
        return createHash('shake256', { outputLength: 64 }).update(data).digest();
    }
    return createHash(alg).update(data).digest();
}

function expectedSignAlgoOid(sigAlg: SignatureAlgorithm, hashAlg: CmsHashAlgorithmName): string | undefined {
    if (sigAlg === 'ed25519') return '1.3.101.112';
    if (sigAlg === 'ed448') return '1.3.101.113';
    if (sigAlg === 'rsa-pss') return '1.2.840.113549.1.1.10';
    if (sigAlg === 'rsa-pkcs1v15') {
        switch (hashAlg) {
            case 'sha256': return '1.2.840.113549.1.1.11';
            case 'sha384': return '1.2.840.113549.1.1.12';
            case 'sha512': return '1.2.840.113549.1.1.13';
            case 'sha3-256': return '2.16.840.1.101.3.4.3.14';
            case 'sha3-384': return '2.16.840.1.101.3.4.3.15';
            case 'sha3-512': return '2.16.840.1.101.3.4.3.16';
            default: return undefined;
        }
    }
    if (sigAlg === 'ecdsa') {
        switch (hashAlg) {
            case 'sha256': return '1.2.840.10045.4.3.2';
            case 'sha384': return '1.2.840.10045.4.3.3';
            case 'sha512': return '1.2.840.10045.4.3.4';
            case 'sha3-256': return '2.16.840.1.101.3.4.3.10';
            case 'sha3-384': return '2.16.840.1.101.3.4.3.11';
            case 'sha3-512': return '2.16.840.1.101.3.4.3.12';
            default: return undefined;
        }
    }
    return undefined;
}

/**
 * Creates a `node-pades` `Signer` backed by a CSC API v2 QTSP.
 * Ideal for single-call `signPdf()` flows (QSeal / server-side signing, static PIN/OTP,
 * pre-obtained SAD, or interactive `authorize` callback).
 */
export function createCscSigner(options: CreateCscSignerOptions): Signer {
    if (!options.credentialID) {
        throw new CscError('createCscSigner requires a non-empty credentialID', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }

    let cachedCerts: { leafDer: Buffer; chainDer: Buffer[] } | undefined;

    const loadCerts = async (): Promise<{ leafDer: Buffer; chainDer: Buffer[] }> => {
        if (!cachedCerts) {
            const info = await options.client.credentialsInfo({
                credentialID: options.credentialID,
                certificates: 'chain',
            });
            if (info.key?.status && info.key.status !== 'enabled') {
                throw new CscError(
                    `CSC credential "${options.credentialID}" key is "${info.key.status}" (expected "enabled")`,
                    { code: 'CSC_CONFIGURATION_ERROR' },
                );
            }
            if (info.cert?.status && info.cert.status !== 'valid') {
                throw new CscError(
                    `CSC credential "${options.credentialID}" certificate is "${info.cert.status}" (expected "valid")`,
                    { code: 'CSC_CONFIGURATION_ERROR' },
                );
            }
            cachedCerts = extractCredentialCertificates(info);
        }
        return cachedCerts;
    };

    return {
        signatureAlgorithm: options.signatureAlgorithm,
        pssSaltLength: options.pssSaltLength,

        async getCertificate(): Promise<Buffer> {
            return (await loadCerts()).leafDer;
        },

        async getCertificateChain(): Promise<Buffer[]> {
            return (await loadCerts()).chainDer;
        },

        async sign(input: SignInput): Promise<Buffer> {
            const { hashBase64, hashAlgorithmOID, signAlgo, signAlgoParams } = buildCscHashParams(input);

            let sad: string | undefined;
            if (options.useCredentialToken) {
                sad = undefined;
            } else if (options.authorize) {
                sad = await options.authorize({
                    credentialID: options.credentialID,
                    hashBase64,
                    hashAlgorithmOID,
                    signInput: input,
                });
            } else if (options.sad) {
                sad = options.sad;
            } else {
                const authRes = await options.client.credentialsAuthorize({
                    credentialID: options.credentialID,
                    numSignatures: 1,
                    hashes: [hashBase64],
                    hashAlgorithmOID,
                    PIN: options.pin,
                    OTP: options.otp,
                    description: options.description,
                    clientData: options.clientData,
                });
                sad = authRes.SAD;
            }

            if (!options.useCredentialToken && !sad) {
                throw new CscError('CSC authorization returned an empty SAD', {
                    code: 'CSC_INVALID_RESPONSE',
                });
            }

            const signRes = await options.client.signaturesSignHash({
                credentialID: options.credentialID,
                ...(sad ? { SAD: sad } : {}),
                hashes: [hashBase64],
                hashAlgorithmOID,
                signAlgo,
                signAlgoParams,
                clientData: options.clientData,
            });

            if (!signRes.signatures || signRes.signatures.length < 1) {
                throw new CscError('CSC /signatures/signHash did not return signatures', {
                    code: 'CSC_INVALID_RESPONSE',
                });
            }
            return decodeStrictBase64(signRes.signatures[0]!, 'CSC /signatures/signHash signature');
        },
    };
}

/**
 * Phase 1 of stateless two-step CSC API v2 signing (SCAL2 / OTP / OAuth2 / multi-document batch):
 * fetches the credential certificate chain from CSC, prepares 1..N PDFs with `prepareSignature()`,
 * and returns the prepared PDFs, JSON-serializable `state`, and ready-to-send `authorizeRequest`
 * so all documents can be authorized with a single OTP / SAD.
 */
export async function prepareCscBatch(
    documents: Array<Buffer | PrepareCscBatchDocument>,
    options: PrepareCscBatchOptions,
): Promise<PrepareCscBatchResult> {
    if (!options.credentialID) {
        throw new CscError('prepareCscBatch requires a non-empty credentialID', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }
    if (!Array.isArray(documents) || documents.length === 0) {
        throw new CscError('prepareCscBatch requires at least one PDF document', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }

    const info = await options.client.credentialsInfo({
        credentialID: options.credentialID,
        certificates: 'chain',
    });
    if (info.key?.status && info.key.status !== 'enabled') {
        throw new CscError(
            `CSC credential "${options.credentialID}" key is "${info.key.status}" (expected "enabled")`,
            { code: 'CSC_CONFIGURATION_ERROR' },
        );
    }
    if (info.cert?.status && info.cert.status !== 'valid') {
        throw new CscError(
            `CSC credential "${options.credentialID}" certificate is "${info.cert.status}" (expected "valid")`,
            { code: 'CSC_CONFIGURATION_ERROR' },
        );
    }
    if (
        typeof info.multisign === 'number' &&
        Number.isInteger(info.multisign) &&
        info.multisign > 0 &&
        documents.length > info.multisign
    ) {
        throw new CscError(
            `Batch size (${documents.length}) exceeds credential multisign limit (${info.multisign})`,
            { code: 'CSC_BATCH_MISMATCH' },
        );
    }
    const { leafDer, chainDer } = extractCredentialCertificates(info);

    const preparedResults: PrepareSignatureResult[] = [];
    for (const entry of documents) {
        const pdf = Buffer.isBuffer(entry) ? entry : entry.pdf;
        const docOpts = Buffer.isBuffer(entry) ? undefined : entry.options;
        const merged = { ...options.defaults, ...docOpts, certificate: leafDer };
        preparedResults.push(prepareSignature(pdf, merged));
    }

    const firstParams = buildCscHashParams(preparedResults[0]!.toBeSigned);
    const hashAlgorithm = preparedResults[0]!.toBeSigned.hashAlgorithm;
    const { hashAlgorithmOID, signAlgo, signAlgoParams } = firstParams;

    // CSC /signatures/signHash accepts one (hashAlgorithmOID, signAlgo, signAlgoParams) per batch call
    const hashesBase64: string[] = [firstParams.hashBase64];
    for (let i = 1; i < preparedResults.length; i++) {
        const tbs = preparedResults[i]!.toBeSigned;
        const itemParams = buildCscHashParams(tbs);
        if (
            tbs.hashAlgorithm !== hashAlgorithm ||
            itemParams.hashAlgorithmOID !== hashAlgorithmOID ||
            itemParams.signAlgo !== signAlgo ||
            itemParams.signAlgoParams !== signAlgoParams
        ) {
            throw new CscError(
                `All documents in a CSC batch must share the same hashAlgorithm and signatureAlgorithm (mismatch at document index ${i})`,
                { code: 'CSC_BATCH_MISMATCH' },
            );
        }
        hashesBase64.push(itemParams.hashBase64);
    }

    const state: PreparedCscBatchState = {
        version: 1,
        credentialID: options.credentialID,
        hashAlgorithm,
        hashAlgorithmOID,
        signAlgo,
        signAlgoParams,
        hashesBase64,
        certificateChainBase64: chainDer.map((c) => c.toString('base64')),
        items: preparedResults.map((r) => r.state),
    };

    return {
        preparedPdfs: preparedResults.map((r) => r.preparedPdf),
        state,
        authorizeRequest: {
            credentialID: options.credentialID,
            numSignatures: hashesBase64.length,
            hashes: hashesBase64,
            hashAlgorithmOID,
        },
    };
}

/**
 * Phase 2 of stateless two-step CSC API v2 signing:
 * strictly verifies `preparedPdfs` and recomputes all expected hashes from `state.items` BEFORE calling
 * `signatures/signHash` (preventing SCAL1 signing-oracle tampering and SCAL2 SAD burn on corrupted PDFs),
 * then injects each signature and upgrades to the requested PAdES level (`B-B`, `B-T`, `B-LT`, `B-LTA`).
 */
export async function finalizeCscBatch(
    preparedPdfs: Buffer[],
    state: PreparedCscBatchState,
    options: FinalizeCscBatchOptions,
): Promise<Buffer[]> {
    if (
        !state ||
        state.version !== 1 ||
        !Array.isArray(state.items) ||
        state.items.length === 0 ||
        !Array.isArray(state.hashesBase64) ||
        !Array.isArray(state.certificateChainBase64)
    ) {
        throw new CscError('Invalid or unsupported PreparedCscBatchState', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }
    if (!Array.isArray(preparedPdfs) || preparedPdfs.length !== state.items.length) {
        throw new CscError(
            `preparedPdfs length (${preparedPdfs?.length ?? 0}) does not match PreparedCscBatchState items (${state.items.length})`,
            { code: 'CSC_BATCH_MISMATCH' },
        );
    }
    if (state.hashesBase64.length !== state.items.length) {
        throw new CscError('PreparedCscBatchState hashesBase64 length does not match items length', {
            code: 'CSC_BATCH_MISMATCH',
        });
    }

    // Pre-validate every preparedPdf SHA-256, ByteRange documentDigest, SignedAttributes binding, and signAlgo
    // BEFORE invoking signatures/signHash (prevents signing-oracle tampering & burning one-time SADs)
    const firstSigAlg = state.items[0]!.signatureAlgorithm;
    const expectedHashOid = isPureEdDsaAlgorithm(firstSigAlg)
        ? undefined
        : hashAlgorithmToOid(state.hashAlgorithm);
    if (state.hashAlgorithmOID !== expectedHashOid) {
        throw new CscError('PreparedCscBatchState hashAlgorithmOID does not match hashAlgorithm', {
            code: 'CSC_BATCH_MISMATCH',
        });
    }
    const expectedSigOid = expectedSignAlgoOid(firstSigAlg, state.hashAlgorithm);
    if (!expectedSigOid || state.signAlgo !== expectedSigOid) {
        throw new CscError('PreparedCscBatchState signAlgo does not match signatureAlgorithm/hashAlgorithm', {
            code: 'CSC_BATCH_MISMATCH',
        });
    }
    for (let i = 0; i < state.items.length; i++) {
        const item = state.items[i]!;
        const pdf = preparedPdfs[i];
        if (!Buffer.isBuffer(pdf)) {
            throw new CscError(`preparedPdfs[${i}] is not a Buffer`, { code: 'CSC_BATCH_MISMATCH' });
        }
        if (item.hashAlgorithm !== state.hashAlgorithm || item.signatureAlgorithm !== firstSigAlg) {
            throw new CscError(`PreparedCscBatchState item[${i}] algorithm mismatch`, {
                code: 'CSC_BATCH_MISMATCH',
            });
        }
        const actualSha256 = createHash('sha256').update(pdf).digest('hex');
        if (actualSha256 !== item.preparedPdfSha256) {
            throw new CscError(
                `preparedPdfs[${i}] SHA-256 does not match PreparedCscBatchState (corrupted or reordered PDF)`,
                { code: 'CSC_BATCH_MISMATCH' },
            );
        }
        // Recompute actual ByteRange digest from preparedPdf and verify binding to documentDigest & signedAttrsDer
        const [o1, l1, o2, l2] = item.byteRange;
        if (
            !Array.isArray(item.byteRange) ||
            item.byteRange.length !== 4 ||
            o1 !== 0 ||
            l1 <= 0 ||
            o2 <= l1 ||
            l2 <= 0 ||
            o2 + l2 !== pdf.length
        ) {
            throw new CscError(`PreparedCscBatchState item[${i}] has invalid ByteRange`, {
                code: 'CSC_BATCH_MISMATCH',
            });
        }
        const brBytes = Buffer.concat([pdf.subarray(o1, o1 + l1), pdf.subarray(o2, o2 + l2)]);
        const recomputedDocDigest = computeDigestBytes(item.hashAlgorithm, brBytes);
        const stateDocDigest = Buffer.from(item.documentDigestBase64, 'base64');
        const signedAttrsDer = Buffer.from(item.signedAttrsSetDerBase64, 'base64');
        if (!recomputedDocDigest.equals(stateDocDigest) || !signedAttrsDer.includes(recomputedDocDigest)) {
            throw new CscError(
                `PreparedCscBatchState item[${i}] SignedAttributes are not bound to preparedPdfs[${i}] ByteRange digest`,
                { code: 'CSC_BATCH_MISMATCH' },
            );
        }
        const expectedHashB64 = computeExpectedCscHashBase64(
            item.hashAlgorithm,
            item.signatureAlgorithm,
            signedAttrsDer,
        );
        if (state.hashesBase64[i] !== expectedHashB64) {
            throw new CscError(
                `PreparedCscBatchState hashesBase64[${i}] does not match SignedAttributes digest`,
                { code: 'CSC_BATCH_MISMATCH' },
            );
        }
    }

    let rawSignaturesBase64: string[];
    if (options.precomputedSignatures) {
        if (options.precomputedSignatures.length !== state.items.length) {
            throw new CscError(
                `precomputedSignatures length (${options.precomputedSignatures.length}) does not match batch size (${state.items.length})`,
                { code: 'CSC_BATCH_MISMATCH' },
            );
        }
        rawSignaturesBase64 = options.precomputedSignatures;
    } else {
        if (!options.client || (!options.sad && !options.useCredentialToken)) {
            throw new CscError(
                'finalizeCscBatch requires (client + sad), (client + useCredentialToken), or precomputedSignatures',
                { code: 'CSC_CONFIGURATION_ERROR' },
            );
        }
        const signRes = await options.client.signaturesSignHash({
            credentialID: state.credentialID,
            ...(options.sad ? { SAD: options.sad } : {}),
            hashes: state.hashesBase64,
            hashAlgorithmOID: state.hashAlgorithmOID,
            signAlgo: state.signAlgo,
            signAlgoParams: state.signAlgoParams,
            clientData: options.clientData,
        });
        if (!signRes.signatures || signRes.signatures.length !== state.items.length) {
            throw new CscError('CSC /signatures/signHash did not return expected signatures', {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        rawSignaturesBase64 = signRes.signatures;
    }

    const certificateChain: Array<Buffer | string> = [
        ...state.certificateChainBase64.map((b64) => Buffer.from(b64, 'base64')),
        ...(options.extraCertificateChain ?? []),
    ];

    const {
        client: _c,
        sad: _s,
        useCredentialToken: _uct,
        precomputedSignatures: _ps,
        clientData: _cd,
        extraCertificateChain: _ec,
        ...padesFinalizeOpts
    } = options;

    const signedPdfs: Array<Buffer | undefined> = new Array(state.items.length);
    for (let i = 0; i < state.items.length; i++) {
        let sigValue: Buffer;
        try {
            sigValue = decodeStrictBase64(
                rawSignaturesBase64[i]!,
                `CSC /signatures/signHash signature[${i}]`,
            );
        } catch (err) {
            throw new CscError(
                err instanceof Error ? err.message : `Invalid base64 signature at index ${i}`,
                {
                    code: 'CSC_INVALID_RESPONSE',
                    signatures: rawSignaturesBase64,
                    partialResults: signedPdfs,
                    cause: err,
                },
            );
        }
        try {
            signedPdfs[i] = await finalizeSignature(preparedPdfs[i]!, state.items[i]!, {
                ...padesFinalizeOpts,
                signatureValue: sigValue,
                certificateChain,
            });
        } catch (err) {
            const isRetryable = err instanceof PadesError ? err.retryable : false;
            throw new CscError(
                `Failed to finalize batch PDF at index ${i}: ${err instanceof Error ? err.message : String(err)}`,
                {
                    code: isRetryable ? 'CSC_HTTP_ERROR' : 'CSC_INVALID_RESPONSE',
                    retryable: isRetryable,
                    signatures: rawSignaturesBase64,
                    partialResults: signedPdfs,
                    cause: err,
                },
            );
        }
    }

    return signedPdfs as Buffer[];
}

export interface CreateCscTsaClientOptions {
    /** CSC API v2 client instance supporting `signaturesTimestamp()` */
    client: {
        signaturesTimestamp(req: CscSignaturesTimestampRequest): Promise<CscSignaturesTimestampResponse>;
    };
    /** Include a random positive 64-bit hex nonce per CSC v2 §11.13 (default: true) */
    includeNonce?: boolean;
    /** Verify returned RFC 3161 TimeStampToken (imprint, algorithm, nonce, TSA EKU) via `node-pades` (default: true) */
    verifyToken?: boolean;
    /** Optional CSC `clientData` forwarded to `/signatures/timestamp` */
    clientData?: string;
}

/**
 * Adapts a CSC API v2 `/signatures/timestamp` endpoint (§11.13) into a `node-pades` `TsaClient`
 * for PAdES B-T / B-LT / B-LTA signing and `addDocTimestamp` / `extendLta`.
 */
export function createCscTsaClient(options: CreateCscTsaClientOptions): TsaClient {
    const includeNonce = options.includeNonce ?? true;
    const verifyToken = options.verifyToken ?? true;
    return {
        async getTimestampToken(digest: Buffer, hashAlgorithm: HashAlgorithmName): Promise<Buffer> {
            const hashAlgo = hashAlgorithmToOid(hashAlgorithm);
            let nonceHex: string | undefined;
            let expectedNonce: bigint | undefined;
            if (includeNonce) {
                // CSC v2 §11.13: nonce SHALL be hex-encoded; clear MSB so ASN.1 INTEGER is always positive
                const nonceBytes = randomBytes(8);
                nonceBytes[0] = nonceBytes[0]! & 0x7f;
                nonceHex = nonceBytes.toString('hex');
                expectedNonce = BigInt('0x' + nonceHex);
            }
            const res = await options.client.signaturesTimestamp({
                hash: digest.toString('base64'),
                hashAlgo,
                nonce: nonceHex,
                clientData: options.clientData,
            });
            const tokenDer = decodeStrictBase64(res.timestamp, 'CSC /signatures/timestamp token');
            if (verifyToken) {
                const check = verifyTimestampToken(tokenDer, digest, {
                    expectedNonce,
                    isPreHashed: true,
                    expectedHashAlgorithm: hashAlgorithm,
                });
                if (!check.valid) {
                    throw new CscError(
                        `Invalid RFC 3161 TimeStampToken from CSC /signatures/timestamp: ${check.error}`,
                        { code: 'CSC_INVALID_RESPONSE' },
                    );
                }
            }
            return tokenDer;
        },
    };
}

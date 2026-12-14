import {
    finalizeSignature,
    prepareSignature,
    type PrepareSignatureResult,
    type Signer,
    type SignInput,
} from 'node-pades';
import { extractCscHashBase64, extractCscSignAlgo, hashAlgorithmToOid } from './algorithms.js';
import { extractCredentialCertificates } from './client.js';
import { CscError } from './errors.js';
import type {
    CreateCscSignerOptions,
    FinalizeCscBatchOptions,
    PrepareCscBatchDocument,
    PrepareCscBatchOptions,
    PrepareCscBatchResult,
    PreparedCscBatchState,
} from './types.js';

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
            const hashBase64 = extractCscHashBase64(input);
            const hashAlgorithmOID = hashAlgorithmToOid(input.hashAlgorithm);
            const { signAlgo, signAlgoParams } = extractCscSignAlgo(input);

            let sad: string;
            if (options.authorize) {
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
                    hash: [hashBase64],
                    hashAlgorithmOID,
                    PIN: options.pin,
                    OTP: options.otp,
                    description: options.description,
                    clientData: options.clientData,
                });
                sad = authRes.SAD;
            }

            if (!sad) {
                throw new CscError('CSC authorization returned an empty SAD', {
                    code: 'CSC_INVALID_RESPONSE',
                });
            }

            const isPureEdDsa =
                input.signatureAlgorithm === 'ed25519' || input.signatureAlgorithm === 'ed448';
            const signRes = await options.client.signaturesSignHash({
                credentialID: options.credentialID,
                SAD: sad,
                hash: [hashBase64],
                hashAlgorithmOID: isPureEdDsa ? undefined : hashAlgorithmOID,
                signAlgo,
                signAlgoParams,
                clientData: options.clientData,
            });

            const sigBytes = Buffer.from(signRes.signatures[0]!, 'base64');
            if (sigBytes.length === 0) {
                throw new CscError('CSC /signatures/signHash decoded to an empty signature buffer', {
                    code: 'CSC_INVALID_RESPONSE',
                });
            }
            return sigBytes;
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
    const { leafDer, chainDer } = extractCredentialCertificates(info);

    const preparedResults: PrepareSignatureResult[] = [];
    for (const entry of documents) {
        const pdf = Buffer.isBuffer(entry) ? entry : entry.pdf;
        const docOpts = Buffer.isBuffer(entry) ? undefined : entry.options;
        const merged = { ...options.defaults, ...docOpts, certificate: leafDer };
        preparedResults.push(prepareSignature(pdf, merged));
    }

    const firstTbs = preparedResults[0]!.toBeSigned;
    const hashAlgorithm = firstTbs.hashAlgorithm;
    const hashAlgorithmOID = hashAlgorithmToOid(hashAlgorithm);
    const { signAlgo, signAlgoParams } = extractCscSignAlgo(firstTbs);

    // CSC /signatures/signHash accepts one (hashAlgorithmOID, signAlgo, signAlgoParams) per batch call
    for (let i = 1; i < preparedResults.length; i++) {
        const tbs = preparedResults[i]!.toBeSigned;
        const itemAlgo = extractCscSignAlgo(tbs);
        if (
            tbs.hashAlgorithm !== hashAlgorithm ||
            itemAlgo.signAlgo !== signAlgo ||
            itemAlgo.signAlgoParams !== signAlgoParams
        ) {
            throw new CscError(
                `All documents in a CSC batch must share the same hashAlgorithm and signatureAlgorithm (mismatch at document index ${i})`,
                { code: 'CSC_BATCH_MISMATCH' },
            );
        }
    }

    const hashesBase64 = preparedResults.map((r) => extractCscHashBase64(r.toBeSigned));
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
            hash: hashesBase64,
            hashAlgorithmOID,
        },
    };
}

/**
 * Phase 2 of stateless two-step CSC API v2 signing:
 * invokes `signatures/signHash` once with the authorized `sad` for all documents in the batch,
 * then injects each signature into its prepared PDF and upgrades to the requested PAdES level
 * (`B-B`, `B-T`, `B-LT`, `B-LTA`).
 */
export async function finalizeCscBatch(
    preparedPdfs: Buffer[],
    state: PreparedCscBatchState,
    options: FinalizeCscBatchOptions,
): Promise<Buffer[]> {
    if (!state || state.version !== 1 || !Array.isArray(state.items) || state.items.length === 0) {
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
    if (!options.sad) {
        throw new CscError('finalizeCscBatch requires a non-empty sad', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }

    const firstSigAlg = state.items[0]!.signatureAlgorithm;
    const isPureEdDsa = firstSigAlg === 'ed25519' || firstSigAlg === 'ed448';

    const signRes = await options.client.signaturesSignHash({
        credentialID: state.credentialID,
        SAD: options.sad,
        hash: state.hashesBase64,
        hashAlgorithmOID: isPureEdDsa ? undefined : state.hashAlgorithmOID,
        signAlgo: state.signAlgo,
        signAlgoParams: state.signAlgoParams,
        clientData: options.clientData,
    });

    const certificateChain: Array<Buffer | string> = [
        ...state.certificateChainBase64.map((b64) => Buffer.from(b64, 'base64')),
        ...(options.extraCertificateChain ?? []),
    ];

    const { client: _c, sad: _s, clientData: _cd, extraCertificateChain: _ec, ...padesFinalizeOpts } =
        options;

    const signedPdfs: Buffer[] = [];
    for (let i = 0; i < state.items.length; i++) {
        const sigValue = Buffer.from(signRes.signatures[i]!, 'base64');
        if (sigValue.length === 0) {
            throw new CscError(`CSC /signatures/signHash returned an empty signature at index ${i}`, {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        const signed = await finalizeSignature(preparedPdfs[i]!, state.items[i]!, {
            ...padesFinalizeOpts,
            signatureValue: sigValue,
            certificateChain,
        });
        signedPdfs.push(signed);
    }

    return signedPdfs;
}

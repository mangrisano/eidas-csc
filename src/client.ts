import { X509Certificate } from 'node:crypto';
import { CscError } from './errors.js';
import { CscHttpTransport } from './http.js';
import type {
    CscClientOptions,
    CscCredentialsAuthorizeRequest,
    CscCredentialsAuthorizeResponse,
    CscCredentialsInfoRequest,
    CscCredentialsInfoResponse,
    CscCredentialsListRequest,
    CscCredentialsListResponse,
    CscCredentialsSendOtpRequest,
    CscInfoRequest,
    CscInfoResponse,
    CscSignaturesSignHashRequest,
    CscSignaturesSignHashResponse,
} from './types.js';

/**
 * Zero-dependency Cloud Signature Consortium (CSC) API v2.0 / v2.2 client.
 */
export class CscClient {
    private readonly http: CscHttpTransport;

    constructor(options: CscClientOptions) {
        this.http = new CscHttpTransport(options);
    }

    /** `POST /info` — discovers RSSP capabilities, supported algorithms, and auth methods. */
    async info(request: CscInfoRequest = {}): Promise<CscInfoResponse> {
        const res = await this.http.postJson<CscInfoResponse>('info', request);
        if (!res || typeof res.specs !== 'string' || !Array.isArray(res.methods)) {
            throw new CscError('Invalid CSC /info response', { code: 'CSC_INVALID_RESPONSE' });
        }
        return res;
    }

    /** `POST /credentials/list` — lists signing credentials available to the authenticated user. */
    async credentialsList(request: CscCredentialsListRequest = {}): Promise<CscCredentialsListResponse> {
        const res = await this.http.postJson<CscCredentialsListResponse>('credentials/list', request, {
            requireAuth: true,
        });
        if (!res || !Array.isArray(res.credentialIDs)) {
            throw new CscError('Invalid CSC /credentials/list response', {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        return res;
    }

    /** `POST /credentials/info` — fetches certificate chain, key algorithms, and auth metadata. */
    async credentialsInfo(request: CscCredentialsInfoRequest): Promise<CscCredentialsInfoResponse> {
        if (!request.credentialID) {
            throw new CscError('credentialsInfo requires a non-empty credentialID', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const res = await this.http.postJson<CscCredentialsInfoResponse>(
            'credentials/info',
            { certificates: 'chain', ...request },
            { requireAuth: true },
        );
        if (!res || !res.key || !res.cert) {
            throw new CscError('Invalid CSC /credentials/info response (missing key or cert)', {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        return res;
    }

    /** `POST /credentials/sendOTP` — triggers an out-of-band OTP delivery (SMS/email/app) for a credential. */
    async credentialsSendOTP(request: CscCredentialsSendOtpRequest): Promise<void> {
        if (!request.credentialID) {
            throw new CscError('credentialsSendOTP requires a non-empty credentialID', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        await this.http.postJson<void>('credentials/sendOTP', request, {
            requireAuth: true,
            allowEmptyBody: true,
        });
    }

    /**
     * `POST /credentials/authorize` — authorizes one or more hashes (SCAL2) and returns a SAD
     * (Signature Activation Data) token.
     */
    async credentialsAuthorize(
        request: CscCredentialsAuthorizeRequest,
    ): Promise<CscCredentialsAuthorizeResponse> {
        if (!request.credentialID) {
            throw new CscError('credentialsAuthorize requires a non-empty credentialID', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (!Number.isInteger(request.numSignatures) || request.numSignatures < 1) {
            throw new CscError('credentialsAuthorize requires numSignatures >= 1', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (request.hashes && request.hashes.length !== request.numSignatures) {
            throw new CscError(
                `credentialsAuthorize hashes length (${request.hashes.length}) must match numSignatures (${request.numSignatures})`,
                { code: 'CSC_CONFIGURATION_ERROR' },
            );
        }
        const res = await this.http.postJson<CscCredentialsAuthorizeResponse>(
            'credentials/authorize',
            request,
            { requireAuth: true },
        );
        if (!res || typeof res.SAD !== 'string' || res.SAD.length === 0) {
            throw new CscError('Invalid CSC /credentials/authorize response (missing SAD)', {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        return res;
    }

    /**
     * `POST /signatures/signHash` — signs one or more hashes using the authorized SAD and returns
     * base64-encoded raw signature values.
     */
    async signaturesSignHash(
        request: CscSignaturesSignHashRequest,
    ): Promise<CscSignaturesSignHashResponse> {
        if (!request.credentialID || !request.SAD) {
            throw new CscError('signaturesSignHash requires credentialID and SAD', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (!Array.isArray(request.hashes) || request.hashes.length === 0) {
            throw new CscError('signaturesSignHash requires a non-empty hashes array', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const res = await this.http.postJson<CscSignaturesSignHashResponse>(
            'signatures/signHash',
            request,
            { requireAuth: true },
        );
        if (!res || !Array.isArray(res.signatures) || res.signatures.length !== request.hashes.length) {
            throw new CscError(
                `Invalid CSC /signatures/signHash response: expected ${request.hashes.length} signatures, got ${Array.isArray(res?.signatures) ? res.signatures.length : 'none'}`,
                { code: 'CSC_INVALID_RESPONSE' },
            );
        }
        for (const sig of res.signatures) {
            if (typeof sig !== 'string' || sig.length === 0) {
                throw new CscError('CSC /signatures/signHash returned an empty signature entry', {
                    code: 'CSC_INVALID_RESPONSE',
                });
            }
        }
        return res;
    }
}

/**
 * Extracts and validates the leaf certificate and intermediate/root chain from a CSC `credentials/info` response.
 */
export function extractCredentialCertificates(info: CscCredentialsInfoResponse): {
    leafDer: Buffer;
    chainDer: Buffer[];
} {
    const rawCerts = info.cert?.certificates;
    if (!Array.isArray(rawCerts) || rawCerts.length === 0) {
        throw new CscError('CSC credential does not contain any X.509 certificates', {
            code: 'CSC_INVALID_RESPONSE',
        });
    }
    const decoded = rawCerts.map((entry, idx) => {
        if (typeof entry !== 'string' || entry.trim().length === 0) {
            throw new CscError(`CSC cert.certificates[${idx}] is empty or not a string`, {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        // CSC v2 certificates are base64-encoded DER (some RSSPs include PEM headers — X509Certificate handles both)
        const trimmed = entry.trim();
        const input = trimmed.includes('-----BEGIN') ? trimmed : Buffer.from(trimmed, 'base64');
        try {
            return Buffer.from(new X509Certificate(input).raw);
        } catch (err) {
            throw new CscError(`CSC cert.certificates[${idx}] is not a valid X.509 certificate`, {
                code: 'CSC_INVALID_RESPONSE',
                cause: err,
            });
        }
    });

    return {
        leafDer: decoded[0]!,
        chainDer: decoded.slice(1),
    };
}

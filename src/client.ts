import { X509Certificate } from 'node:crypto';
import { CscError } from './errors.js';
import { CscHttpTransport } from './http.js';
import type {
    CscAuthLoginRequest,
    CscAuthLoginResponse,
    CscAuthRevokeRequest,
    CscClientOptions,
    CscCredentialsAuthorizeRequest,
    CscCredentialsAuthorizeResponse,
    CscCredentialsExtendTransactionRequest,
    CscCredentialsExtendTransactionResponse,
    CscCredentialsInfoRequest,
    CscCredentialsInfoResponse,
    CscCredentialsListRequest,
    CscCredentialsListResponse,
    CscCredentialsSendOtpRequest,
    CscInfoRequest,
    CscInfoResponse,
    CscSignaturesSignDocRequest,
    CscSignaturesSignDocResponse,
    CscSignaturesSignHashAsyncResponse,
    CscSignaturesSignHashRequest,
    CscSignaturesSignHashResponse,
    CscSignaturesSignPollingRequest,
    CscSignaturesSignPollingResponse,
    CscSignaturesTimestampRequest,
    CscSignaturesTimestampResponse,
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
     * `POST /auth/login` — authenticates with HTTP Basic credentials or a `refresh_token`
     * on RSSPs using CSC non-OAuth2 authentication (§11.2).
     */
    async authLogin(request: CscAuthLoginRequest): Promise<CscAuthLoginResponse> {
        let authorizationHeader: string | undefined;
        const body: Record<string, unknown> = {};
        if (request.refresh_token !== undefined) {
            body['refresh_token'] = request.refresh_token;
        } else if (request.username !== undefined) {
            const basic = Buffer.from(
                `${request.username}:${request.password ?? ''}`,
                'utf8',
            ).toString('base64');
            authorizationHeader = `Basic ${basic}`;
        } else {
            throw new CscError('authLogin requires either username/password or refresh_token', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (request.rememberMe !== undefined) body['rememberMe'] = request.rememberMe;
        if (request.clientData !== undefined) body['clientData'] = request.clientData;

        const res = await this.http.postJson<CscAuthLoginResponse>('auth/login', body, {
            authorizationHeader,
        });
        if (!res || typeof res.access_token !== 'string' || res.access_token.length === 0) {
            throw new CscError('Invalid CSC /auth/login response (missing access_token)', {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        return res;
    }

    /** `POST /auth/revoke` — revokes an access or refresh token (§11.3). */
    async authRevoke(request: CscAuthRevokeRequest): Promise<void> {
        if (!request.token) {
            throw new CscError('authRevoke requires a non-empty token', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        await this.http.postJson<void>('auth/revoke', request, {
            requireAuth: true,
            allowEmptyBody: true,
        });
    }

    /**
     * `POST /credentials/extendTransaction` — extends the validity of a transaction / SAD (§11.9).
     * `hashes` is required for SCAL2 and optional for SCAL1.
     */
    async credentialsExtendTransaction(
        request: CscCredentialsExtendTransactionRequest,
    ): Promise<CscCredentialsExtendTransactionResponse> {
        if (!request.credentialID || !request.SAD) {
            throw new CscError('credentialsExtendTransaction requires credentialID and SAD', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (request.hashes !== undefined && (!Array.isArray(request.hashes) || request.hashes.length === 0)) {
            throw new CscError('credentialsExtendTransaction hashes, when provided, must be non-empty', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const res = await this.http.postJson<CscCredentialsExtendTransactionResponse>(
            'credentials/extendTransaction',
            request,
            { requireAuth: true },
        );
        if (!res || typeof res.SAD !== 'string' || res.SAD.length === 0) {
            throw new CscError('Invalid CSC /credentials/extendTransaction response (missing SAD)', {
                code: 'CSC_INVALID_RESPONSE',
            });
        }
        return res;
    }

    /**
     * `POST /signatures/signHash` — signs one or more hashes using the authorized SAD (or credential-scoped token).
     * Sync (`operationMode: 'S'` or omitted) returns `{ signatures: string[] }`;
     * Async (`operationMode: 'A'`) returns `{ responseID: string }`.
     */
    async signaturesSignHash(
        request: CscSignaturesSignHashRequest & { operationMode: 'A' },
    ): Promise<CscSignaturesSignHashAsyncResponse>;
    async signaturesSignHash(
        request: CscSignaturesSignHashRequest & { operationMode?: 'S' },
    ): Promise<CscSignaturesSignHashResponse>;
    async signaturesSignHash(
        request: CscSignaturesSignHashRequest,
    ): Promise<CscSignaturesSignHashResponse | CscSignaturesSignHashAsyncResponse>;
    async signaturesSignHash(
        request: CscSignaturesSignHashRequest,
    ): Promise<CscSignaturesSignHashResponse | CscSignaturesSignHashAsyncResponse> {
        if (!request.credentialID) {
            throw new CscError('signaturesSignHash requires credentialID', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (!Array.isArray(request.hashes) || request.hashes.length === 0) {
            throw new CscError('signaturesSignHash requires a non-empty hashes array', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const res = await this.http.postJson<Partial<CscSignaturesSignHashResponse>>(
            'signatures/signHash',
            request,
            { requireAuth: true },
        );
        if (request.operationMode === 'A') {
            if (!res || typeof res.responseID !== 'string' || res.responseID.length === 0) {
                throw new CscError(
                    'Invalid CSC /signatures/signHash async response (missing responseID)',
                    { code: 'CSC_INVALID_RESPONSE' },
                );
            }
            return { responseID: res.responseID };
        }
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
        return { signatures: res.signatures, responseID: res.responseID };
    }

    /**
     * `POST /signatures/signDoc` — requests server-side signing of one or more documents or document digests (§11.11).
     */
    async signaturesSignDoc(
        request: CscSignaturesSignDocRequest,
    ): Promise<CscSignaturesSignDocResponse> {
        if (!request.credentialID && !request.signatureQualifier) {
            throw new CscError('signaturesSignDoc requires either credentialID or signatureQualifier', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const hasDocs = Array.isArray(request.documents) && request.documents.length > 0;
        const hasDigests = Array.isArray(request.documentDigests) && request.documentDigests.length > 0;
        if (!hasDocs && !hasDigests) {
            throw new CscError('signaturesSignDoc requires non-empty documents or documentDigests', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const res = await this.http.postJson<CscSignaturesSignDocResponse>(
            'signatures/signDoc',
            request,
            { requireAuth: true },
        );
        if (request.operationMode === 'A') {
            if (!res || typeof res.responseID !== 'string' || res.responseID.length === 0) {
                throw new CscError('Invalid CSC /signatures/signDoc async response (missing responseID)', {
                    code: 'CSC_INVALID_RESPONSE',
                });
            }
            return res;
        }
        if (
            !res ||
            (!Array.isArray(res.DocumentWithSignature) && !Array.isArray(res.SignatureObject))
        ) {
            throw new CscError(
                'Invalid CSC /signatures/signDoc response (missing DocumentWithSignature or SignatureObject)',
                { code: 'CSC_INVALID_RESPONSE' },
            );
        }
        return res;
    }

    /**
     * `POST /signatures/signPolling` — polls the result of an asynchronous (`operationMode: 'A'`) signing request (§11.12).
     * Maps HTTP 202 (with empty body or `{"error":"accepted_request"}`) to `{ pending: true }`.
     */
    async signaturesSignPolling(
        request: CscSignaturesSignPollingRequest,
    ): Promise<CscSignaturesSignPollingResponse> {
        if (!request.requestID) {
            throw new CscError('signaturesSignPolling requires a non-empty requestID', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const { status, data } = await this.http.postJsonWithStatus<
            CscSignaturesSignPollingResponse | undefined
        >('signatures/signPolling', request, { requireAuth: true, allowEmptyBody: true });

        if (status === 202) {
            return { pending: true };
        }
        if (
            !data ||
            (!Array.isArray(data.signatures) &&
                !Array.isArray(data.DocumentWithSignature) &&
                !Array.isArray(data.SignatureObject))
        ) {
            throw new CscError(
                'Invalid CSC /signatures/signPolling response (missing signatures, DocumentWithSignature, or SignatureObject)',
                { code: 'CSC_INVALID_RESPONSE', httpStatus: status },
            );
        }
        return data;
    }

    /**
     * `POST /signatures/timestamp` — obtains an RFC 3161 TimeStampToken from the RSSP (§11.10).
     */
    async signaturesTimestamp(
        request: CscSignaturesTimestampRequest,
    ): Promise<CscSignaturesTimestampResponse> {
        if (!request.hash || !request.hashAlgo) {
            throw new CscError('signaturesTimestamp requires hash and hashAlgo OID', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        const res = await this.http.postJson<CscSignaturesTimestampResponse>(
            'signatures/timestamp',
            request,
            { requireAuth: true },
        );
        if (!res || typeof res.timestamp !== 'string' || res.timestamp.length === 0) {
            throw new CscError('Invalid CSC /signatures/timestamp response (missing timestamp)', {
                code: 'CSC_INVALID_RESPONSE',
            });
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

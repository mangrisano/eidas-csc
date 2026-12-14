import { createHash, randomBytes } from 'node:crypto';
import { CscError } from './errors.js';

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RESPONSE_BYTES = 1 * 1024 * 1024; // 1 MiB

export interface PkcePair {
    /** High-entropy RFC 7636 code_verifier (base64url, 43 chars) */
    codeVerifier: string;
    /** SHA-256 base64url code_challenge */
    codeChallenge: string;
    codeChallengeMethod: 'S256';
}

export interface BuildOAuth2AuthorizeUrlOptions {
    /** OAuth2 authorization endpoint URL (e.g. `https://rssp.example.com/oauth2/authorize`) */
    authorizeUrl: string;
    clientId: string;
    redirectUri: string;
    /**
     * CSC API v2 OAuth2 scope:
     * - `'service'`: service-level authentication (`credentials/list`, `credentials/info`)
     * - `'credential'`: SCAL2 credential authorization (returns a token/SAD bound to `hashes`)
     */
    scope: 'service' | 'credential' | (string & {});
    /** Opaque CSRF protection state value (use `generateOAuth2State()`) */
    state?: string;
    /** PKCE S256 code_challenge (from `generatePkcePair()`) */
    codeChallenge?: string;
    codeChallengeMethod?: 'S256';
    /** Required for `scope: 'credential'` */
    credentialID?: string;
    /** Number of signatures to authorize (required for `scope: 'credential'`) */
    numSignatures?: number;
    /** Base64-encoded hashes to bind in SCAL2 (CSC v2 §8.2.1; converted to base64url per spec) */
    hashes?: string[];
    /** Hash algorithm OID (required when `hashes` are provided for RSA/ECDSA) */
    hashAlgorithmOID?: string;
    description?: string;
    accountToken?: string;
    lang?: string;
    clientData?: string;
    /** Allow `http://` authorizeUrl for local testing only (default: false) */
    allowInsecureHttp?: boolean;
}

export interface ExchangeOAuth2CodeOptions {
    /** OAuth2 token endpoint URL (e.g. `https://rssp.example.com/oauth2/token`) */
    tokenUrl: string;
    clientId: string;
    clientSecret?: string;
    code: string;
    redirectUri: string;
    /** PKCE code_verifier matching the code_challenge sent in `buildOAuth2AuthorizeUrl()` */
    codeVerifier?: string;
    timeoutMs?: number;
    maxResponseBytes?: number;
    allowInsecureHttp?: boolean;
    fetchFn?: typeof fetch;
}

export interface RefreshOAuth2TokenOptions {
    tokenUrl: string;
    clientId: string;
    clientSecret?: string;
    refreshToken: string;
    scope?: string;
    timeoutMs?: number;
    maxResponseBytes?: number;
    allowInsecureHttp?: boolean;
    fetchFn?: typeof fetch;
}

export interface OAuth2TokenResponse {
    accessToken: string;
    tokenType: string;
    expiresIn?: number;
    refreshToken?: string;
    scope?: string;
    /** Optional SAD returned directly by some CSC v2 QTSPs on `scope=credential` */
    sad?: string;
}

function assertSafeOAuthUrl(rawUrl: string, label: string, allowInsecureHttp = false): URL {
    let parsed: URL;
    try {
        parsed = new URL(rawUrl);
    } catch (err) {
        throw new CscError(`Invalid ${label}: "${rawUrl}"`, {
            code: 'CSC_CONFIGURATION_ERROR',
            cause: err,
        });
    }
    if (parsed.protocol !== 'https:' && !(allowInsecureHttp && parsed.protocol === 'http:')) {
        throw new CscError(
            `${label} must use https:// (got "${parsed.protocol}"). Pass allowInsecureHttp: true only for local testing.`,
            { code: 'CSC_CONFIGURATION_ERROR' },
        );
    }
    return parsed;
}

function toBase64Url(base64OrBuf: string | Buffer): string {
    const buf = Buffer.isBuffer(base64OrBuf) ? base64OrBuf : Buffer.from(base64OrBuf, 'base64');
    return buf.toString('base64url');
}

/**
 * Generates an RFC 7636 PKCE `S256` `(codeVerifier, codeChallenge)` pair.
 */
export function generatePkcePair(): PkcePair {
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
    return {
        codeVerifier,
        codeChallenge,
        codeChallengeMethod: 'S256',
    };
}

/**
 * Generates a cryptographically random OAuth2 `state` parameter (256-bit base64url).
 */
export function generateOAuth2State(): string {
    return randomBytes(32).toString('base64url');
}

/**
 * Builds a CSC API v2 §8.2 OAuth2 `/oauth2/authorize` URL for either `scope=service`
 * or SCAL2 `scope=credential` (with `credentialID`, `numSignatures`, `hash`, and PKCE `S256`).
 */
export function buildOAuth2AuthorizeUrl(options: BuildOAuth2AuthorizeUrlOptions): string {
    if (!options.clientId || !options.redirectUri) {
        throw new CscError('buildOAuth2AuthorizeUrl requires clientId and redirectUri', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }
    const url = assertSafeOAuthUrl(options.authorizeUrl, 'authorizeUrl', options.allowInsecureHttp);

    if (options.scope === 'credential') {
        if (!options.credentialID) {
            throw new CscError('OAuth2 scope="credential" requires credentialID', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (!Number.isInteger(options.numSignatures) || (options.numSignatures ?? 0) < 1) {
            throw new CscError('OAuth2 scope="credential" requires numSignatures >= 1', {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }
        if (options.hashes && options.hashes.length !== options.numSignatures) {
            throw new CscError(
                `OAuth2 hashes length (${options.hashes.length}) must match numSignatures (${options.numSignatures})`,
                { code: 'CSC_CONFIGURATION_ERROR' },
            );
        }
    }

    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', options.clientId);
    url.searchParams.set('redirect_uri', options.redirectUri);
    url.searchParams.set('scope', options.scope);

    if (options.state) url.searchParams.set('state', options.state);
    if (options.codeChallenge) {
        url.searchParams.set('code_challenge', options.codeChallenge);
        url.searchParams.set('code_challenge_method', options.codeChallengeMethod ?? 'S256');
    }
    if (options.credentialID) url.searchParams.set('credentialID', options.credentialID);
    if (options.numSignatures !== undefined) {
        url.searchParams.set('numSignatures', String(options.numSignatures));
    }
    if (options.hashes && options.hashes.length > 0) {
        // CSC API v2 §8.2.1: `hashes` query parameter is comma-separated base64url-encoded hash values
        url.searchParams.set('hashes', options.hashes.map((h) => toBase64Url(h)).join(','));
    }
    if (options.hashAlgorithmOID) url.searchParams.set('hashAlgorithmOID', options.hashAlgorithmOID);
    if (options.description) url.searchParams.set('description', options.description);
    if (options.accountToken) url.searchParams.set('account_token', options.accountToken);
    if (options.lang) url.searchParams.set('lang', options.lang);
    if (options.clientData) url.searchParams.set('clientData', options.clientData);

    return url.toString();
}

async function postFormToken(
    tokenUrl: string,
    params: URLSearchParams,
    options: {
        timeoutMs?: number;
        maxResponseBytes?: number;
        allowInsecureHttp?: boolean;
        fetchFn?: typeof fetch;
    },
): Promise<OAuth2TokenResponse> {
    assertSafeOAuthUrl(tokenUrl, 'tokenUrl', options.allowInsecureHttp);
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    const fetchFn = options.fetchFn ?? fetch;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let response: Response;
    let rawBytes: Buffer;
    try {
        response = await fetchFn(tokenUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                Accept: 'application/json',
            },
            body: params.toString(),
            redirect: 'error',
            signal: controller.signal,
        });
        if (!response.body) {
            rawBytes = Buffer.alloc(0);
        } else {
            const reader = response.body.getReader();
            const chunks: Uint8Array[] = [];
            let total = 0;
            try {
                while (true) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    if (value) {
                        total += value.byteLength;
                        if (total > maxBytes) {
                            await reader.cancel();
                            throw new CscError(
                                `OAuth2 token response exceeded maxResponseBytes (${maxBytes} bytes)`,
                                { code: 'CSC_INVALID_RESPONSE', httpStatus: response.status },
                            );
                        }
                        chunks.push(value);
                    }
                }
            } finally {
                reader.releaseLock();
            }
            rawBytes = Buffer.concat(chunks);
        }
    } catch (err) {
        if (err instanceof CscError) throw err;
        const isAbort = err instanceof Error && err.name === 'AbortError';
        throw new CscError(
            isAbort
                ? `OAuth2 token request timed out after ${timeoutMs}ms`
                : `OAuth2 token network error: ${err instanceof Error ? err.message : String(err)}`,
            {
                code: isAbort ? 'CSC_TIMEOUT' : 'CSC_HTTP_ERROR',
                retryable: true,
                cause: err,
            },
        );
    } finally {
        clearTimeout(timer);
    }

    let json: Record<string, unknown>;
    try {
        json = JSON.parse(rawBytes.toString('utf8')) as Record<string, unknown>;
    } catch (err) {
        throw new CscError(`OAuth2 token endpoint returned invalid JSON (HTTP ${response.status})`, {
            code: response.ok ? 'CSC_INVALID_RESPONSE' : 'CSC_HTTP_ERROR',
            httpStatus: response.status,
            retryable: response.status >= 500 || response.status === 429,
            cause: err,
        });
    }

    if (!response.ok) {
        const cscError = typeof json['error'] === 'string' ? json['error'] : undefined;
        const cscDesc =
            typeof json['error_description'] === 'string' ? json['error_description'] : undefined;
        throw new CscError(
            cscError
                ? `OAuth2 token error "${cscError}"${cscDesc ? `: ${cscDesc}` : ''}`
                : `OAuth2 token HTTP ${response.status} ${response.statusText}`,
            {
                code: cscError ? 'CSC_API_ERROR' : 'CSC_HTTP_ERROR',
                httpStatus: response.status,
                cscError,
                cscErrorDescription: cscDesc,
                retryable: response.status >= 500 || response.status === 429,
            },
        );
    }

    if (typeof json['access_token'] !== 'string' || json['access_token'].length === 0) {
        throw new CscError('OAuth2 token response missing access_token', {
            code: 'CSC_INVALID_RESPONSE',
            httpStatus: response.status,
        });
    }

    return {
        accessToken: json['access_token'],
        tokenType: typeof json['token_type'] === 'string' ? json['token_type'] : 'Bearer',
        expiresIn: typeof json['expires_in'] === 'number' ? json['expires_in'] : undefined,
        refreshToken: typeof json['refresh_token'] === 'string' ? json['refresh_token'] : undefined,
        scope: typeof json['scope'] === 'string' ? json['scope'] : undefined,
        sad: typeof json['SAD'] === 'string' ? json['SAD'] : undefined,
    };
}

/**
 * Exchanges an OAuth2 authorization `code` (with optional PKCE `codeVerifier`) at the CSC `/oauth2/token` endpoint.
 */
export async function exchangeOAuth2Code(
    options: ExchangeOAuth2CodeOptions,
): Promise<OAuth2TokenResponse> {
    if (!options.clientId || !options.code || !options.redirectUri) {
        throw new CscError('exchangeOAuth2Code requires clientId, code, and redirectUri', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }
    const params = new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: options.clientId,
        code: options.code,
        redirect_uri: options.redirectUri,
    });
    if (options.clientSecret) params.set('client_secret', options.clientSecret);
    if (options.codeVerifier) params.set('code_verifier', options.codeVerifier);
    return postFormToken(options.tokenUrl, params, options);
}

/**
 * Refreshes an OAuth2 access token using a `refresh_token` at the CSC `/oauth2/token` endpoint.
 */
export async function refreshOAuth2Token(
    options: RefreshOAuth2TokenOptions,
): Promise<OAuth2TokenResponse> {
    if (!options.clientId || !options.refreshToken) {
        throw new CscError('refreshOAuth2Token requires clientId and refreshToken', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }
    const params = new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: options.clientId,
        refresh_token: options.refreshToken,
    });
    if (options.clientSecret) params.set('client_secret', options.clientSecret);
    if (options.scope) params.set('scope', options.scope);
    return postFormToken(options.tokenUrl, params, options);
}

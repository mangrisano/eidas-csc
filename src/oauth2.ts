import { createHash, randomBytes } from 'node:crypto';
import { CscError } from './errors.js';
import { assertHttpsUrl, fetchWithBoundedBody } from './http.js';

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
    /** When true (default: false), strictly requires PKCE `codeChallenge` and `hashAlgorithmOID` when `hashes` are provided (CSC v2 §8.2) */
    strictCscV2?: boolean;
    /** Allow `http://` authorizeUrl for local testing only (default: false) */
    allowInsecureHttp?: boolean;
}

export interface RevokeOAuth2TokenOptions {
    /** OAuth2 revocation endpoint URL (e.g. `https://rssp.example.com/oauth2/revoke`) */
    revokeUrl: string;
    clientId: string;
    clientSecret?: string;
    token: string;
    tokenTypeHint?: 'access_token' | 'refresh_token';
    timeoutMs?: number;
    maxResponseBytes?: number;
    allowInsecureHttp?: boolean;
    fetchFn?: typeof fetch;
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
    const url = assertHttpsUrl(options.authorizeUrl, 'authorizeUrl', options.allowInsecureHttp);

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
    // CSC v2 §8.2: PKCE code_challenge is REQUIRED for all OAuth2 scopes when strictCscV2 is enabled
    if (options.strictCscV2 && !options.codeChallenge) {
        throw new CscError('Strict CSC v2 OAuth2 requires PKCE codeChallenge (S256)', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }
    if (options.hashes && options.hashes.length > 0 && !options.hashAlgorithmOID && options.strictCscV2) {
        throw new CscError('Strict CSC v2 OAuth2 requires hashAlgorithmOID when hashes are provided', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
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
    assertHttpsUrl(tokenUrl, 'tokenUrl', options.allowInsecureHttp);
    const { response, rawBytes } = await fetchWithBoundedBody(
        tokenUrl,
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                Accept: 'application/json',
            },
            body: params.toString(),
        },
        {
            timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
            maxResponseBytes: options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
            fetchFn: options.fetchFn ?? fetch,
            label: 'OAuth2 token request',
        },
    );

    let parsedJson: unknown;
    try {
        parsedJson = JSON.parse(rawBytes.toString('utf8'));
    } catch (err) {
        throw new CscError(`OAuth2 token endpoint returned invalid JSON (HTTP ${response.status})`, {
            code: response.ok ? 'CSC_INVALID_RESPONSE' : 'CSC_HTTP_ERROR',
            httpStatus: response.status,
            retryable: response.status >= 500 || response.status === 429,
            cause: err,
        });
    }
    if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
        throw new CscError(`OAuth2 token endpoint returned non-object JSON (HTTP ${response.status})`, {
            code: response.ok ? 'CSC_INVALID_RESPONSE' : 'CSC_HTTP_ERROR',
            httpStatus: response.status,
            retryable: response.status >= 500 || response.status === 429,
        });
    }
    const json = parsedJson as Record<string, unknown>;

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

/**
 * Revokes an OAuth2 access or refresh token at the CSC `/oauth2/revoke` endpoint (RFC 7009).
 */
export async function revokeOAuth2Token(options: RevokeOAuth2TokenOptions): Promise<void> {
    if (!options.clientId || !options.token) {
        throw new CscError('revokeOAuth2Token requires clientId and token', {
            code: 'CSC_CONFIGURATION_ERROR',
        });
    }
    assertHttpsUrl(options.revokeUrl, 'revokeUrl', options.allowInsecureHttp);
    const params = new URLSearchParams({
        client_id: options.clientId,
        token: options.token,
    });
    if (options.clientSecret) params.set('client_secret', options.clientSecret);
    if (options.tokenTypeHint) params.set('token_type_hint', options.tokenTypeHint);

    const { response, rawBytes } = await fetchWithBoundedBody(
        options.revokeUrl,
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                Accept: 'application/json',
            },
            body: params.toString(),
        },
        {
            timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
            maxResponseBytes: options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
            fetchFn: options.fetchFn ?? fetch,
            label: 'OAuth2 revoke request',
        },
    );

    if (!response.ok) {
        let cscError: string | undefined;
        let cscDesc: string | undefined;
        try {
            const j = JSON.parse(rawBytes.toString('utf8')) as Record<string, unknown>;
            if (typeof j['error'] === 'string') cscError = j['error'];
            if (typeof j['error_description'] === 'string') cscDesc = j['error_description'];
        } catch {
            // ignore non-JSON error body
        }
        throw new CscError(
            cscError
                ? `OAuth2 revoke error "${cscError}"${cscDesc ? `: ${cscDesc}` : ''}`
                : `OAuth2 revoke HTTP ${response.status} ${response.statusText}`,
            {
                code: cscError ? 'CSC_API_ERROR' : 'CSC_HTTP_ERROR',
                httpStatus: response.status,
                cscError,
                cscErrorDescription: cscDesc,
                retryable: response.status >= 500 || response.status === 429,
            },
        );
    }
}

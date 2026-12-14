import {
    constants as cryptoConstants,
    createHash,
    privateEncrypt,
    sign as cryptoSign,
    X509Certificate,
} from 'node:crypto';
import type { CscCredentialsInfoResponse } from './types.js';

export interface MockCscCredential {
    credentialID: string;
    /** Signer leaf X.509 certificate (PEM string or DER Buffer) */
    certificate: Buffer | string;
    /** Optional CA chain certificates (PEM strings or DER Buffers) */
    certificateChain?: Array<Buffer | string>;
    /** Signer private key PEM string */
    privateKeyPem: string;
    /** Supported CSC signAlgo OIDs (defaults to RSA-SHA256 + RSA-PSS or Ed25519) */
    algos?: string[];
    /** Maximum signatures per SAD (default: 10) */
    multisign?: number;
    /** Key status (default: 'enabled') */
    keyStatus?: 'enabled' | 'disabled';
    /** Certificate status (default: 'valid') */
    certStatus?: 'valid' | 'expired' | 'revoked' | 'suspended';
}

export interface MockCscFetchOptions {
    /** Credentials exposed by the mock RSSP */
    credentials: MockCscCredential[];
    /** Expected OAuth2 Bearer access token (default: 'mock-access-token') */
    expectedAccessToken?: string;
    /** Optional expected PIN for `credentials/authorize` */
    expectedPin?: string;
    /** Optional expected OTP for `credentials/authorize` */
    expectedOtp?: string;
    /** Optional OAuth2 authorization code accepted by `/oauth2/token` */
    expectedAuthCode?: string;
    /** Optional expected PKCE S256 code_challenge validated against `code_verifier` at `/oauth2/token` */
    expectedCodeChallenge?: string;
    /** Optional OAuth2 `scope=credential` Bearer token accepted by `signatures/signHash` without a `SAD` */
    credentialAccessToken?: string;
    /** Optional HTTP Basic Auth credentials accepted by `POST /auth/login` */
    basicAuth?: { username: string; password: string };
    /** Optional callback to produce a mock RFC 3161 TimeStampToken DER for `POST /signatures/timestamp` */
    timestampProvider?: (digest: Buffer, hashAlgoOid: string) => Promise<Buffer> | Buffer;
}

const SHA256_DIGEST_INFO_PREFIX = Buffer.from('3031300d060960864801650304020105000420', 'hex');
const SHA384_DIGEST_INFO_PREFIX = Buffer.from('3041300d060960864801650304020205000430', 'hex');
const SHA512_DIGEST_INFO_PREFIX = Buffer.from('3051300d060960864801650304020305000440', 'hex');

function certToBase64Der(input: Buffer | string): string {
    return Buffer.from(new X509Certificate(input).raw).toString('base64');
}

/**
 * Creates a zero-dependency in-memory mock CSC API v2 `fetch` implementation for Vitest / Jest CI testing.
 * Enforces Bearer auth, SCAL2 `hashes` binding, single-use `SAD`, `multisign`, PIN/OTP validation,
 * and supports RSA PKCS#1 v1.5 (SHA-256/384/512), Ed25519, Ed448, and `/oauth2/token`.
 */
export function createMockCscFetch(options: MockCscFetchOptions): typeof fetch {
    const expectedToken = options.expectedAccessToken ?? 'mock-access-token';
    const credMap = new Map<string, MockCscCredential>();
    for (const c of options.credentials) {
        credMap.set(c.credentialID, c);
    }

    const activeSads = new Map<string, { credentialID: string; hashes: string[] }>();
    const asyncJobs = new Map<string, { signatures?: string[]; DocumentWithSignature?: string[]; polls: number }>();
    const revokedTokens = new Set<string>();
    let sadSeq = 0;
    let jobSeq = 0;

    const jsonResp = (data: unknown, status = 200): Response =>
        new Response(JSON.stringify(data), {
            status,
            headers: { 'Content-Type': 'application/json' },
        });

    return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
        const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(rawUrl);
        const path = url.pathname.replace(/^\/+/, '').replace(/^csc\/v[12]\//i, '');

        // OAuth2 token endpoint (application/x-www-form-urlencoded)
        if (url.pathname.endsWith('/oauth2/token')) {
            const form = new URLSearchParams(String(init?.body ?? ''));
            const grant = form.get('grant_type');
            if (grant === 'authorization_code') {
                if (options.expectedAuthCode && form.get('code') !== options.expectedAuthCode) {
                    return jsonResp({ error: 'invalid_grant', error_description: 'Invalid authorization code' }, 400);
                }
                if (options.expectedCodeChallenge) {
                    const verifier = form.get('code_verifier') ?? '';
                    const computed = createHash('sha256').update(verifier, 'ascii').digest('base64url');
                    if (computed !== options.expectedCodeChallenge) {
                        return jsonResp({ error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch' }, 400);
                    }
                }
                return jsonResp({
                    access_token: expectedToken,
                    token_type: 'Bearer',
                    expires_in: 3600,
                    refresh_token: 'mock-refresh-token',
                });
            }
            if (grant === 'refresh_token') {
                if (form.get('refresh_token') !== 'mock-refresh-token') {
                    return jsonResp({ error: 'invalid_grant', error_description: 'Invalid refresh_token' }, 400);
                }
                return jsonResp({
                    access_token: expectedToken,
                    token_type: 'Bearer',
                    expires_in: 3600,
                    refresh_token: 'mock-refresh-token-2',
                });
            }
            return jsonResp({ error: 'unsupported_grant_type' }, 400);
        }

        // OAuth2 revoke endpoint (RFC 7009)
        if (url.pathname.endsWith('/oauth2/revoke')) {
            const form = new URLSearchParams(String(init?.body ?? ''));
            const tok = form.get('token');
            if (!tok || !form.get('client_id')) {
                return jsonResp({ error: 'invalid_request', error_description: 'Missing token or client_id' }, 400);
            }
            revokedTokens.add(tok);
            return new Response(null, { status: 200 });
        }

        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        const authHeader = new Headers(init?.headers).get('authorization');

        if (path === 'info') {
            return jsonResp({
                specs: '2.0.0.2',
                name: 'eidas-csc Mock RSSP',
                region: 'EU',
                lang: 'en-US',
                authType: ['oauth2code', 'basic'],
                methods: [
                    'info',
                    'auth/login',
                    'auth/revoke',
                    'credentials/list',
                    'credentials/info',
                    'credentials/sendOTP',
                    'credentials/authorize',
                    'credentials/extendTransaction',
                    'signatures/signHash',
                    'signatures/signDoc',
                    'signatures/signPolling',
                    'signatures/timestamp',
                ],
            });
        }

        if (path === 'auth/login') {
            if (typeof body['refresh_token'] === 'string') {
                if (body['refresh_token'] !== 'mock-refresh-token') {
                    return jsonResp({ error: 'invalid_grant', error_description: 'Invalid refresh_token' }, 400);
                }
                return jsonResp({ access_token: expectedToken, expires_in: 3600, refresh_token: 'mock-refresh-token-2' });
            }
            if (options.basicAuth) {
                const expectedBasic =
                    'Basic ' +
                    Buffer.from(`${options.basicAuth.username}:${options.basicAuth.password}`, 'utf8').toString('base64');
                if (authHeader !== expectedBasic) {
                    return jsonResp({ error: 'unauthorized_client', error_description: 'Invalid Basic credentials' }, 401);
                }
                return jsonResp({ access_token: expectedToken, expires_in: 3600, refresh_token: 'mock-refresh-token' });
            }
            return jsonResp({ error: 'unauthorized_client' }, 401);
        }

        const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : undefined;
        const validBearer =
            bearerToken !== undefined &&
            !revokedTokens.has(bearerToken) &&
            (bearerToken === expectedToken ||
                (options.credentialAccessToken !== undefined &&
                    bearerToken === options.credentialAccessToken));
        if (!validBearer) {
            return jsonResp({ error: 'unauthorized_client', error_description: 'Invalid Bearer token' }, 401);
        }

        if (path === 'auth/revoke') {
            const tok = typeof body['token'] === 'string' ? body['token'] : undefined;
            if (!tok) {
                return jsonResp({ error: 'invalid_request', error_description: 'Missing token' }, 400);
            }
            revokedTokens.add(tok);
            return new Response(null, { status: 204 });
        }

        if (path === 'credentials/extendTransaction') {
            const credId = String(body['credentialID'] ?? '');
            const sad = String(body['SAD'] ?? '');
            const newHashes = Array.isArray(body['hashes']) ? (body['hashes'] as string[]) : undefined;
            const entry = activeSads.get(sad);
            if (!entry || entry.credentialID !== credId) {
                return jsonResp({ error: 'invalid_sad', error_description: 'Cannot extend unknown SAD' }, 400);
            }
            activeSads.delete(sad);
            const newSad = `MOCK-SAD-${++sadSeq}`;
            // CSC v2 §11.9 Note 31: extendTransaction may bind new hashes to the extended SAD
            activeSads.set(newSad, { credentialID: credId, hashes: newHashes ?? entry.hashes });
            return jsonResp({ SAD: newSad, expiresIn: 300 });
        }

        if (path === 'signatures/timestamp') {
            const hashB64 = String(body['hash'] ?? '');
            const hashAlgo = String(body['hashAlgo'] ?? '');
            const nonce = body['nonce'];
            if (!hashB64 || !hashAlgo) {
                return jsonResp({ error: 'invalid_request' }, 400);
            }
            // CSC v2 §11.13: nonce SHALL be a hex-encoded string
            if (nonce !== undefined && (typeof nonce !== 'string' || !/^[0-9a-fA-F]+$/.test(nonce))) {
                return jsonResp(
                    { error: 'invalid_request', error_description: 'Invalid or non-hex "nonce" parameter' },
                    400,
                );
            }
            const tokenBuf = options.timestampProvider
                ? await options.timestampProvider(Buffer.from(hashB64, 'base64'), hashAlgo)
                : Buffer.from(`MOCK-TST:${hashAlgo}:${hashB64}`, 'utf8');
            return jsonResp({ timestamp: tokenBuf.toString('base64') });
        }

        if (path === 'signatures/signDoc') {
            const credId = typeof body['credentialID'] === 'string' ? body['credentialID'] : undefined;
            const qualifier =
                typeof body['signatureQualifier'] === 'string' ? body['signatureQualifier'] : undefined;
            if (!credId && !qualifier) {
                return jsonResp({ error: 'invalid_request', error_description: 'Missing credentialID or signatureQualifier' }, 400);
            }
            const sad = typeof body['SAD'] === 'string' ? body['SAD'] : undefined;
            const isCredScopedBearer =
                options.credentialAccessToken !== undefined &&
                bearerToken === options.credentialAccessToken;
            if (!isCredScopedBearer) {
                const entry = sad ? activeSads.get(sad) : undefined;
                if (!entry || (credId && entry.credentialID !== credId)) {
                    return jsonResp({ error: 'invalid_sad', error_description: 'Missing or invalid SAD for signDoc' }, 400);
                }
                activeSads.delete(sad!);
            }
            const docs = Array.isArray(body['documents']) ? (body['documents'] as Array<{ document: string }>) : [];
            const signedDocs = docs.map((d) =>
                Buffer.concat([Buffer.from(d.document, 'base64'), Buffer.from('\n%SIGNED-BY-MOCK\n', 'ascii')]).toString(
                    'base64',
                ),
            );
            if (body['operationMode'] === 'A') {
                const responseID = `MOCK-JOB-${++jobSeq}`;
                asyncJobs.set(responseID, { DocumentWithSignature: signedDocs, polls: 0 });
                return jsonResp({ responseID });
            }
            return jsonResp({ DocumentWithSignature: signedDocs });
        }

        if (path === 'signatures/signPolling') {
            const requestID = String(body['requestID'] ?? '');
            const job = asyncJobs.get(requestID);
            if (!job) {
                return jsonResp({ error: 'invalid_request', error_description: 'Unknown requestID' }, 400);
            }
            job.polls++;
            if (job.polls === 1) {
                // CSC v2 §11.12: HTTP 202 with JSON body {"error":"accepted_request"}
                return jsonResp({ error: 'accepted_request', error_description: 'Request still processing' }, 202);
            }
            asyncJobs.delete(requestID);
            return jsonResp(
                job.signatures
                    ? { signatures: job.signatures }
                    : { DocumentWithSignature: job.DocumentWithSignature },
            );
        }

        if (path === 'credentials/list') {
            return jsonResp({ credentialIDs: [...credMap.keys()] });
        }

        if (path === 'credentials/info') {
            const cred = credMap.get(String(body['credentialID'] ?? ''));
            if (!cred) {
                return jsonResp({ error: 'invalid_request', error_description: 'Unknown credentialID' }, 400);
            }
            const x509 = new X509Certificate(cred.certificate);
            const keyType = x509.publicKey.asymmetricKeyType;
            const defaultAlgos =
                keyType === 'ed25519'
                    ? ['1.3.101.112']
                    : keyType === 'ed448'
                        ? ['1.3.101.113']
                        : keyType === 'ec'
                            ? ['1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4']
                            : ['1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13'];
            const info: CscCredentialsInfoResponse = {
                credentialID: cred.credentialID,
                key: {
                    status: cred.keyStatus ?? 'enabled',
                    algo: cred.algos ?? defaultAlgos,
                    len: x509.publicKey.asymmetricKeyDetails?.modulusLength ?? 256,
                },
                cert: {
                    status: cred.certStatus ?? 'valid',
                    certificates: [
                        certToBase64Der(cred.certificate),
                        ...(cred.certificateChain ?? []).map(certToBase64Der),
                    ],
                },
                SCAL: '2',
                multisign: cred.multisign ?? 10,
            };
            return jsonResp(info);
        }

        if (path === 'credentials/sendOTP') {
            return new Response(null, { status: 204 });
        }

        if (path === 'credentials/authorize') {
            const credId = String(body['credentialID'] ?? '');
            const cred = credMap.get(credId);
            if (!cred) {
                return jsonResp({ error: 'invalid_request', error_description: 'Unknown credentialID' }, 400);
            }
            if (options.expectedPin !== undefined && body['PIN'] !== options.expectedPin) {
                return jsonResp({ error: 'invalid_pin', error_description: 'Wrong PIN' }, 400);
            }
            if (options.expectedOtp !== undefined && body['OTP'] !== options.expectedOtp) {
                return jsonResp({ error: 'invalid_otp', error_description: 'Wrong OTP' }, 400);
            }
            const hashes = Array.isArray(body['hashes']) ? (body['hashes'] as string[]) : [];
            const maxMulti = cred.multisign ?? 10;
            if (hashes.length > maxMulti) {
                return jsonResp({ error: 'invalid_request', error_description: 'Exceeds multisign limit' }, 400);
            }
            const sad = `MOCK-SAD-${++sadSeq}`;
            activeSads.set(sad, { credentialID: credId, hashes });
            return jsonResp({ SAD: sad, expiresIn: 300 });
        }

        if (path === 'signatures/signHash') {
            const credId = String(body['credentialID'] ?? '');
            const sad = typeof body['SAD'] === 'string' ? body['SAD'] : undefined;
            const hashes = Array.isArray(body['hashes']) ? (body['hashes'] as string[]) : [];
            const signAlgo = String(body['signAlgo'] ?? '');
            const isCredScopedBearer =
                options.credentialAccessToken !== undefined &&
                authHeader === `Bearer ${options.credentialAccessToken}`;

            const SUPPORTED_MOCK_ALGOS = new Set([
                '1.2.840.113549.1.1.11',
                '1.2.840.113549.1.1.12',
                '1.2.840.113549.1.1.13',
                '1.3.101.112',
                '1.3.101.113',
            ]);
            if (!SUPPORTED_MOCK_ALGOS.has(signAlgo)) {
                return jsonResp(
                    { error: 'invalid_request', error_description: `Unsupported signAlgo: ${signAlgo}` },
                    400,
                );
            }

            if (!isCredScopedBearer) {
                const entry = sad ? activeSads.get(sad) : undefined;
                if (
                    !entry ||
                    entry.credentialID !== credId ||
                    JSON.stringify(entry.hashes) !== JSON.stringify(hashes)
                ) {
                    return jsonResp({ error: 'invalid_sad', error_description: 'SAD invalid or hash mismatch' }, 400);
                }
                activeSads.delete(sad!);
            }
            const cred = credMap.get(credId);
            if (!cred) {
                return jsonResp({ error: 'invalid_request', error_description: 'Unknown credentialID' }, 400);
            }

            const signatures = hashes.map((hB64) => {
                const payload = Buffer.from(hB64, 'base64');
                if (signAlgo === '1.2.840.113549.1.1.11') {
                    return privateEncrypt(
                        { key: cred.privateKeyPem, padding: cryptoConstants.RSA_PKCS1_PADDING },
                        Buffer.concat([SHA256_DIGEST_INFO_PREFIX, payload]),
                    ).toString('base64');
                }
                if (signAlgo === '1.2.840.113549.1.1.12') {
                    return privateEncrypt(
                        { key: cred.privateKeyPem, padding: cryptoConstants.RSA_PKCS1_PADDING },
                        Buffer.concat([SHA384_DIGEST_INFO_PREFIX, payload]),
                    ).toString('base64');
                }
                if (signAlgo === '1.2.840.113549.1.1.13') {
                    return privateEncrypt(
                        { key: cred.privateKeyPem, padding: cryptoConstants.RSA_PKCS1_PADDING },
                        Buffer.concat([SHA512_DIGEST_INFO_PREFIX, payload]),
                    ).toString('base64');
                }
                if (signAlgo === '1.3.101.112' || signAlgo === '1.3.101.113') {
                    return cryptoSign(null, payload, cred.privateKeyPem).toString('base64');
                }
                throw new Error(`Mock RSSP unsupported signAlgo: ${signAlgo}`);
            });

            if (body['operationMode'] === 'A') {
                const responseID = `MOCK-JOB-${++jobSeq}`;
                asyncJobs.set(responseID, { signatures, polls: 0 });
                return jsonResp({ responseID });
            }

            return jsonResp({ signatures });
        }

        return jsonResp({ error: 'not_found' }, 404);
    }) as typeof fetch;
}

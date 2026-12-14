import { CscError } from './errors.js';
import type { AccessTokenProvider } from './types.js';

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB

export interface CscHttpTransportOptions {
    baseUrl: string;
    accessToken?: AccessTokenProvider;
    headers?: Record<string, string>;
    timeoutMs?: number;
    maxResponseBytes?: number;
    allowInsecureHttp?: boolean;
    fetchFn?: typeof fetch;
}

/**
 * Hardened JSON-over-HTTPS transport for CSC API v2 endpoints.
 * Enforces HTTPS by default, disables redirects, enforces response byte limits,
 * and translates CSC v2 `{ error, error_description }` payloads into typed `CscError`.
 */
export class CscHttpTransport {
    private readonly baseUrl: string;
    private readonly accessToken?: AccessTokenProvider;
    private readonly extraHeaders: Record<string, string>;
    private readonly timeoutMs: number;
    private readonly maxResponseBytes: number;
    private readonly fetchFn: typeof fetch;

    constructor(options: CscHttpTransportOptions) {
        let parsed: URL;
        try {
            parsed = new URL(options.baseUrl);
        } catch (err) {
            throw new CscError(`Invalid CSC baseUrl: "${options.baseUrl}"`, {
                code: 'CSC_CONFIGURATION_ERROR',
                cause: err,
            });
        }
        if (parsed.protocol !== 'https:' && !(options.allowInsecureHttp && parsed.protocol === 'http:')) {
            throw new CscError(
                `CSC baseUrl must use https:// (got "${parsed.protocol}"). Pass allowInsecureHttp: true only for local testing.`,
                { code: 'CSC_CONFIGURATION_ERROR' },
            );
        }
        this.baseUrl = options.baseUrl.replace(/\/+$/, '');
        this.accessToken = options.accessToken;
        this.extraHeaders = { ...(options.headers ?? {}) };
        this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
        this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
        this.fetchFn = options.fetchFn ?? fetch;
    }

    async postJson<TResponse>(
        endpoint: string,
        body: unknown,
        options?: { requireAuth?: boolean; allowEmptyBody?: boolean },
    ): Promise<TResponse> {
        const url = `${this.baseUrl}/${endpoint.replace(/^\/+/, '')}`;
        const headers: Record<string, string> = {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            ...this.extraHeaders,
        };

        if (this.accessToken !== undefined) {
            const token =
                typeof this.accessToken === 'function' ? await this.accessToken() : this.accessToken;
            // RFC 6750: reject empty or control/non-printable characters before touching Headers (prevents token leak & CRLF injection)
            if (!token || typeof token !== 'string' || !/^[\x21-\x7e]+$/.test(token)) {
                throw new CscError(
                    'CSC accessToken is empty or contains invalid header characters',
                    { code: 'CSC_CONFIGURATION_ERROR' },
                );
            }
            for (const key of Object.keys(headers)) {
                if (key.toLowerCase() === 'authorization') {
                    delete headers[key];
                }
            }
            headers['Authorization'] = `Bearer ${token}`;
        } else if (options?.requireAuth) {
            throw new CscError(`CSC endpoint "${endpoint}" requires an accessToken`, {
                code: 'CSC_CONFIGURATION_ERROR',
            });
        }

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);

        let response: Response;
        let rawBytes: Buffer;
        try {
            response = await this.fetchFn(url, {
                method: 'POST',
                headers,
                body: JSON.stringify(body ?? {}),
                redirect: 'error',
                signal: controller.signal,
            });
            // Keep timer active through body streaming to prevent slow-body DoS
            rawBytes = await readBoundedBody(response, this.maxResponseBytes);
        } catch (err) {
            if (err instanceof CscError) throw err;
            const isAbort = err instanceof Error && err.name === 'AbortError';
            throw new CscError(
                isAbort
                    ? `CSC request to "${endpoint}" timed out after ${this.timeoutMs}ms`
                    : `CSC network error calling "${endpoint}": ${err instanceof Error ? err.message : String(err)}`,
                {
                    code: isAbort ? 'CSC_TIMEOUT' : 'CSC_HTTP_ERROR',
                    retryable: true,
                    cause: err,
                },
            );
        } finally {
            clearTimeout(timer);
        }

        const text = rawBytes.toString('utf8').trim();

        let json: unknown;
        if (text.length > 0) {
            try {
                json = JSON.parse(text);
            } catch (err) {
                if (!response.ok) {
                    throw new CscError(
                        `CSC HTTP ${response.status} ${response.statusText} on "${endpoint}"`,
                        {
                            code: 'CSC_HTTP_ERROR',
                            httpStatus: response.status,
                            retryable: response.status >= 500 || response.status === 429,
                            cause: err,
                        },
                    );
                }
                throw new CscError(`CSC endpoint "${endpoint}" returned invalid JSON`, {
                    code: 'CSC_INVALID_RESPONSE',
                    httpStatus: response.status,
                    cause: err,
                });
            }
        }

        if (!response.ok) {
            const errObj =
                json && typeof json === 'object' ? (json as Record<string, unknown>) : undefined;
            const cscError = typeof errObj?.['error'] === 'string' ? errObj['error'] : undefined;
            const cscDesc =
                typeof errObj?.['error_description'] === 'string'
                    ? errObj['error_description']
                    : undefined;
            throw new CscError(
                cscError
                    ? `CSC API error "${cscError}" on "${endpoint}"${cscDesc ? `: ${cscDesc}` : ''}`
                    : `CSC HTTP ${response.status} ${response.statusText} on "${endpoint}"`,
                {
                    code: cscError ? 'CSC_API_ERROR' : 'CSC_HTTP_ERROR',
                    httpStatus: response.status,
                    cscError,
                    cscErrorDescription: cscDesc,
                    retryable: response.status >= 500 || response.status === 429,
                },
            );
        }

        if (text.length === 0) {
            if (options?.allowEmptyBody) {
                return undefined as TResponse;
            }
            throw new CscError(`CSC endpoint "${endpoint}" returned an empty response body`, {
                code: 'CSC_INVALID_RESPONSE',
                httpStatus: response.status,
            });
        }

        return json as TResponse;
    }
}

async function readBoundedBody(response: Response, maxBytes: number): Promise<Buffer> {
    if (!response.body) {
        return Buffer.alloc(0);
    }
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
                        `CSC response body exceeded maxResponseBytes limit (${maxBytes} bytes)`,
                        { code: 'CSC_INVALID_RESPONSE', httpStatus: response.status },
                    );
                }
                chunks.push(value);
            }
        }
    } finally {
        reader.releaseLock();
    }
    return Buffer.concat(chunks);
}

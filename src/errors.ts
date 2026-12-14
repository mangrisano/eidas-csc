export type CscErrorCode =
    | 'CSC_CONFIGURATION_ERROR'
    | 'CSC_HTTP_ERROR'
    | 'CSC_API_ERROR'
    | 'CSC_INVALID_RESPONSE'
    | 'CSC_TIMEOUT'
    | 'CSC_UNSUPPORTED_ALGORITHM'
    | 'CSC_BATCH_MISMATCH';

export interface CscErrorOptions {
    code: CscErrorCode;
    httpStatus?: number;
    /** CSC API v2 `error` field (e.g. `invalid_pin`, `invalid_otp`, `invalid_sad`) */
    cscError?: string;
    /** CSC API v2 `error_description` field */
    cscErrorDescription?: string;
    retryable?: boolean;
    /** Raw base64 signatures already returned by CSC `signatures/signHash` (for batch retry without re-consuming SAD) */
    signatures?: string[];
    /** Partially finalized PDFs from a batch when a later document failed (e.g. transient TSA/OCSP error) */
    partialResults?: Array<Buffer | undefined>;
    cause?: unknown;
}

/**
 * Typed error class thrown by `@node-pades/csc` for CSC API v2 protocol, HTTP, and configuration errors.
 */
export class CscError extends Error {
    readonly code: CscErrorCode;
    readonly httpStatus?: number;
    readonly cscError?: string;
    readonly cscErrorDescription?: string;
    readonly retryable: boolean;
    readonly signatures?: string[];
    readonly partialResults?: Array<Buffer | undefined>;

    constructor(message: string, options: CscErrorOptions) {
        super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
        this.name = 'CscError';
        this.code = options.code;
        this.httpStatus = options.httpStatus;
        this.cscError = options.cscError;
        this.cscErrorDescription = options.cscErrorDescription;
        this.retryable = options.retryable ?? false;
        this.signatures = options.signatures;
        this.partialResults = options.partialResults;
    }
}

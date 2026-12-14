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

    constructor(message: string, options: CscErrorOptions) {
        super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
        this.name = 'CscError';
        this.code = options.code;
        this.httpStatus = options.httpStatus;
        this.cscError = options.cscError;
        this.cscErrorDescription = options.cscErrorDescription;
        this.retryable = options.retryable ?? false;
    }
}

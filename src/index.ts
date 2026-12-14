// Standalone CSC API v2 client & helpers (zero runtime dependencies, no node-pades required)
export { CscClient, extractCredentialCertificates } from './client.js';
export { CscError, type CscErrorCode, type CscErrorOptions } from './errors.js';

// CSC API v2 Wire Types
export type {
    AccessTokenProvider,
    CscClientOptions,
    CscCredentialAuthInfo,
    CscCredentialCertInfo,
    CscCredentialKeyInfo,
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

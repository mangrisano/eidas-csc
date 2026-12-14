// CSC API v2 client & helpers
export { CscClient, extractCredentialCertificates } from './client.js';
export { CscError, type CscErrorCode, type CscErrorOptions } from './errors.js';
export {
    buildCscHashParams,
    computeExpectedCscHashBase64,
    extractCscHashBase64,
    extractCscSignAlgo,
    hashAlgorithmToOid,
} from './algorithms.js';

// High-level node-pades remote signing bridge
export { createCscSigner, prepareCscBatch, finalizeCscBatch } from './pades.js';

// Types
export type {
    AccessTokenProvider,
    CreateCscSignerOptions,
    CscAuthorizationInput,
    CscBatchDocumentOptions,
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
    FinalizeCscBatchOptions,
    PrepareCscBatchDocument,
    PrepareCscBatchOptions,
    PrepareCscBatchResult,
    PreparedCscBatchState,
} from './types.js';

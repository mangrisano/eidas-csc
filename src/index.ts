// Standalone CSC API v2 client & helpers (zero runtime dependencies, no node-pades required)
export { CscClient, extractCredentialCertificates } from './client.js';
export { CscError, type CscErrorCode, type CscErrorOptions } from './errors.js';
export {
    buildOAuth2AuthorizeUrl,
    exchangeOAuth2Code,
    generateOAuth2State,
    generatePkcePair,
    refreshOAuth2Token,
    type BuildOAuth2AuthorizeUrlOptions,
    type ExchangeOAuth2CodeOptions,
    type OAuth2TokenResponse,
    type PkcePair,
    type RefreshOAuth2TokenOptions,
} from './oauth2.js';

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

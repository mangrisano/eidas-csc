/** Function or static string returning an OAuth2 / Bearer access token for CSC API v2 */
export type AccessTokenProvider = string | (() => Promise<string> | string);

export interface CscClientOptions {
    /**
     * Base URL of the CSC API v2 service (e.g. `https://rssp.example.com/csc/v2`).
     * Trailing slashes are trimmed automatically.
     */
    baseUrl: string;
    /** OAuth2 Bearer access token (or async provider) for authenticated CSC endpoints */
    accessToken?: AccessTokenProvider;
    /** Optional extra HTTP headers sent on every request */
    headers?: Record<string, string>;
    /** Request timeout in milliseconds (default: 30000) */
    timeoutMs?: number;
    /** Maximum allowed response body size in bytes (default: 4 MiB) */
    maxResponseBytes?: number;
    /**
     * Allow plain `http://` baseUrl (for local testing / mock servers only).
     * Defaults to `false` (requires `https://`).
     */
    allowInsecureHttp?: boolean;
    /** Optional custom fetch implementation (for mTLS, proxies, or testing) */
    fetchFn?: typeof fetch;
}

// ---------------------------------------------------------------------------
// CSC API v2.0 / v2.2 Wire Types (Cloud Signature Consortium Specification)
// ---------------------------------------------------------------------------

export interface CscInfoRequest {
    lang?: string;
}

export interface CscInfoResponse {
    specs: string;
    name: string;
    logo?: string;
    region: string;
    lang: string;
    description?: string;
    authType: string[];
    oauth2?: string;
    methods: string[];
    signAlgorithms?: {
        algos: string[];
        algoParams?: string[];
    };
}

export interface CscCredentialsListRequest {
    userID?: string;
    credentialInfo?: boolean;
    certificates?: 'none' | 'single' | 'chain';
    certInfo?: boolean;
    authInfo?: boolean;
    onlyValid?: boolean;
    lang?: string;
    clientData?: string;
}

export interface CscCredentialKeyInfo {
    status: 'enabled' | 'disabled';
    algo: string[];
    len: number;
    curve?: string;
}

export interface CscCredentialCertInfo {
    status?: 'valid' | 'expired' | 'revoked' | 'suspended';
    /** Base64-encoded DER X.509 certificates (leaf first, followed by chain) */
    certificates?: string[];
    issuerDN?: string;
    serialNumber?: string;
    subjectDN?: string;
    validFrom?: string;
    validTo?: string;
}

export interface CscCredentialAuthInfo {
    mode: 'explicit' | 'oauth2code' | 'implicit';
    expression?: string;
    objects?: Array<{
        type: string;
        id: string;
        label?: string;
        description?: string;
        format?: 'A' | 'N';
        generator?: string;
    }>;
}

export interface CscCredentialsInfoResponse {
    credentialID?: string;
    description?: string;
    signatureQualifier?: string;
    key: CscCredentialKeyInfo;
    cert: CscCredentialCertInfo;
    auth?: CscCredentialAuthInfo;
    SCAL?: '1' | '2';
    multisign: number;
    lang?: string;
}

export interface CscCredentialsListResponse {
    credentialIDs: string[];
    credentialInfos?: CscCredentialsInfoResponse[];
    nextPageToken?: string;
}

export interface CscCredentialsInfoRequest {
    credentialID: string;
    certificates?: 'none' | 'single' | 'chain';
    certInfo?: boolean;
    authInfo?: boolean;
    lang?: string;
    clientData?: string;
}

export interface CscCredentialsSendOtpRequest {
    credentialID: string;
    clientData?: string;
}

export interface CscCredentialsAuthorizeRequest {
    credentialID: string;
    numSignatures: number;
    /** Base64-encoded document/SignedAttributes hashes (CSC API v2 `hashes`, required for SCAL2) */
    hashes?: string[];
    /** Hash algorithm OID (omitted for PureEdDSA Ed25519/Ed448) */
    hashAlgorithmOID?: string;
    PIN?: string;
    OTP?: string;
    authData?: Array<{ id: string; value: string }>;
    description?: string;
    clientData?: string;
}

export interface CscCredentialsAuthorizeResponse {
    SAD: string;
    expiresIn?: number;
}

export interface CscSignaturesSignHashRequest {
    credentialID: string;
    /** Signature Activation Data (required unless authenticated with an OAuth2 `scope=credential` Bearer token) */
    SAD?: string;
    /** Base64-encoded hashes (or raw SignedAttributes for PureEdDSA) — CSC API v2 `hashes` */
    hashes: string[];
    /** Hash algorithm OID (mandatory in CSC v2 for RSA/ECDSA; omitted for PureEdDSA) */
    hashAlgorithmOID?: string;
    /** Signature algorithm OID (e.g. `1.2.840.113549.1.1.11`, `1.2.840.113549.1.1.10`, `1.2.840.10045.4.3.2`) */
    signAlgo: string;
    /** Optional base64-encoded DER AlgorithmIdentifier parameters (e.g. RSASSA-PSS-params) */
    signAlgoParams?: string;
    operationMode?: 'S' | 'A';
    validity_period?: number;
    response_uri?: string;
    clientData?: string;
}

export interface CscSignaturesSignHashResponse {
    /** Base64-encoded raw signature values corresponding 1:1 with `request.hashes` */
    signatures: string[];
    responseID?: string;
}

export interface CscSignaturesSignHashAsyncResponse {
    /** Asynchronous operation identifier to poll via `signaturesSignPolling({ requestID: responseID })` */
    responseID: string;
}

export interface CscAuthLoginRequest {
    /** HTTP Basic Auth username (for non-OAuth2 RSSPs) */
    username?: string;
    /** HTTP Basic Auth password (for non-OAuth2 RSSPs) */
    password?: string;
    /** Refresh token to obtain a new access_token (alternative to username/password) */
    refresh_token?: string;
    rememberMe?: boolean;
    clientData?: string;
}

export interface CscAuthLoginResponse {
    access_token: string;
    expires_in?: number;
    refresh_token?: string;
}

export interface CscAuthRevokeRequest {
    token: string;
    token_type_hint?: 'access_token' | 'refresh_token';
    clientData?: string;
}

export interface CscCredentialsExtendTransactionRequest {
    credentialID: string;
    /** Base64-encoded hashes bound to the extended transaction (mandatory for SCAL2, optional for SCAL1 per §11.9) */
    hashes?: string[];
    hashAlgorithmOID?: string;
    SAD: string;
    clientData?: string;
}

export interface CscCredentialsExtendTransactionResponse {
    SAD: string;
    expiresIn?: number;
}

export interface CscSignaturesTimestampRequest {
    /** Base64-encoded hash to timestamp (RFC 3161 MessageImprint) */
    hash: string;
    /** Hash algorithm OID (CSC v2 `hashAlgo` per §11.13) */
    hashAlgo: string;
    /** Optional hex-encoded random nonce per CSC v2 §11.13 */
    nonce?: string;
    clientData?: string;
}

export interface CscSignaturesTimestampResponse {
    /** Base64-encoded DER RFC 3161 TimeStampToken */
    timestamp: string;
}

export interface CscSignDocDocument {
    /** Base64-encoded document bytes */
    document: string;
    signature_format: 'C' | 'X' | 'P' | 'J';
    conformance_level?: 'Ades-B-B' | 'Ades-B-T' | 'Ades-B-LT' | 'Ades-B-LTA' | (string & {});
    signed_envelope_property?: 'Enveloped' | 'Enveloping' | 'Detached' | 'Attached' | (string & {});
    signAlgo: string;
    signAlgoParams?: string;
    signed_props?: Record<string, unknown>;
}

export interface CscSignDocDocumentDigest {
    hashes: string[];
    hashAlgorithmOID: string;
    signature_format: 'C' | 'X' | 'P' | 'J';
    conformance_level?: string;
    signAlgo: string;
    signAlgoParams?: string;
}

export interface CscSignaturesSignDocRequest {
    /** Credential ID (at least one of `credentialID` or `signatureQualifier` SHALL be present per §11.11) */
    credentialID?: string;
    /** Signature qualifier URI (e.g. `eu_eidas_qes`) when `credentialID` is omitted (§11.11) */
    signatureQualifier?: string;
    SAD?: string;
    documents?: CscSignDocDocument[];
    documentDigests?: CscSignDocDocumentDigest[];
    operationMode?: 'S' | 'A';
    validity_period?: number;
    response_uri?: string;
    returnValidationInfo?: boolean;
    clientData?: string;
}

export interface CscSignaturesSignDocResponse {
    DocumentWithSignature?: string[];
    SignatureObject?: string[];
    validationInfo?: {
        crl?: string[];
        ocsp?: string[];
        certificates?: string[];
    };
    responseID?: string;
}

export interface CscSignaturesSignPollingRequest {
    /** Normative CSC v2 §11.12 request identifier (the `responseID` returned by async `signHash`/`signDoc`) */
    requestID: string;
    /** Optional userID when required by the RSSP (§11.12) */
    userID?: string;
    clientData?: string;
}

export interface CscSignaturesSignPollingResponse {
    signatures?: string[];
    DocumentWithSignature?: string[];
    SignatureObject?: string[];
    /** True when the RSSP returned HTTP 202 (operation still in progress) */
    pending?: boolean;
}

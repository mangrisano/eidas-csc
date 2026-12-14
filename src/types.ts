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

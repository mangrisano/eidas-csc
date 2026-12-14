import type {
    CmsHashAlgorithmName,
    FinalizeSignatureOptions,
    PrepareSignatureOptions,
    PreparedSignatureState,
    SignatureAlgorithm,
    SignInput,
} from 'node-pades';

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
    SAD: string;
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
    /** Base64-encoded raw signature values corresponding 1:1 with `request.hash` */
    signatures: string[];
    responseID?: string;
}

// ---------------------------------------------------------------------------
// High-Level node-pades Bridge Types
// ---------------------------------------------------------------------------

export interface CscAuthorizationInput {
    credentialID: string;
    hashBase64: string;
    hashAlgorithmOID?: string;
    signInput: SignInput;
}

export interface CreateCscSignerOptions {
    /** CSC API v2 client instance */
    client: {
        credentialsInfo(req: CscCredentialsInfoRequest): Promise<CscCredentialsInfoResponse>;
        credentialsAuthorize(req: CscCredentialsAuthorizeRequest): Promise<CscCredentialsAuthorizeResponse>;
        signaturesSignHash(req: CscSignaturesSignHashRequest): Promise<CscSignaturesSignHashResponse>;
    };
    /** CSC credentialID to sign with */
    credentialID: string;
    /** Optional explicit signature algorithm override (inferred from certificate if omitted) */
    signatureAlgorithm?: SignatureAlgorithm;
    /** Optional RSA-PSS salt length in bytes */
    pssSaltLength?: number;
    /**
     * Static PIN / OTP / clientData for automatic `credentials/authorize` (e.g. QSeal / server-side signing).
     * Ignored when `authorize` callback or `sad` is provided.
     */
    pin?: string;
    otp?: string;
    description?: string;
    clientData?: string;
    /** Optional pre-obtained SAD (for SCAL1 or externally authorized flow) */
    sad?: string;
    /** Optional custom callback to obtain a SAD (e.g. prompting user for OTP or exchanging OAuth2 code) */
    authorize?: (input: CscAuthorizationInput) => Promise<string>;
}

/** Per-document signing options for `prepareCscBatch()` (certificate is fetched automatically from CSC) */
export type CscBatchDocumentOptions = Omit<PrepareSignatureOptions, 'certificate'>;

export interface PrepareCscBatchDocument {
    /** Original PDF buffer */
    pdf: Buffer;
    /** Optional per-document PAdES prepare options */
    options?: CscBatchDocumentOptions;
}

export interface PrepareCscBatchOptions {
    /** CSC API v2 client instance */
    client: {
        credentialsInfo(req: CscCredentialsInfoRequest): Promise<CscCredentialsInfoResponse>;
    };
    /** CSC credentialID to sign with */
    credentialID: string;
    /** Default options applied to all documents in the batch (overridden by per-document options) */
    defaults?: CscBatchDocumentOptions;
}

/**
 * JSON-serializable batch state produced by `prepareCscBatch()` and consumed by `finalizeCscBatch()`.
 * Safe to store in Redis / SQL while waiting for user OTP / OAuth2 SCAL2 approval.
 */
export interface PreparedCscBatchState {
    readonly version: 1;
    readonly credentialID: string;
    readonly hashAlgorithm: CmsHashAlgorithmName;
    readonly hashAlgorithmOID?: string;
    readonly signAlgo: string;
    readonly signAlgoParams?: string;
    readonly hashesBase64: string[];
    /** Base64-encoded DER intermediate/root CA certificates returned by `credentials/info` */
    readonly certificateChainBase64: string[];
    readonly items: PreparedSignatureState[];
}

export interface PrepareCscBatchResult {
    /** Prepared PDFs with patched `/ByteRange` and zero-filled `/Contents` placeholders */
    preparedPdfs: Buffer[];
    /** JSON-serializable state to persist until `finalizeCscBatch()` */
    state: PreparedCscBatchState;
    /** Ready-to-send fields for `csc.credentialsAuthorize()` or OAuth2 SCAL2 authorization */
    authorizeRequest: {
        credentialID: string;
        numSignatures: number;
        hashes: string[];
        hashAlgorithmOID?: string;
    };
}

export type FinalizeCscBatchOptions = Omit<FinalizeSignatureOptions, 'signatureValue' | 'certificateChain'> & {
    /** CSC API v2 client instance (optional when `precomputedSignatures` is supplied for retry) */
    client?: {
        signaturesSignHash(req: CscSignaturesSignHashRequest): Promise<CscSignaturesSignHashResponse>;
    };
    /** Signature Activation Data (SAD) obtained from `credentials/authorize` (required unless `precomputedSignatures` is supplied) */
    sad?: string;
    /**
     * Optional pre-obtained base64 signatures from an earlier `signatures/signHash` call
     * (e.g. recovered from `err.signatures` after a transient TSA/OCSP error) to retry PAdES finalization without re-consuming the SAD.
     */
    precomputedSignatures?: string[];
    /** Optional CSC `clientData` forwarded to `signatures/signHash` */
    clientData?: string;
    /** Optional extra certificate chain to append to the chain from `credentials/info` */
    extraCertificateChain?: Array<Buffer | string>;
};

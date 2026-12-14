# eidas-csc

Zero-dependency **CSC API v2** (Cloud Signature Consortium v2.0 / v2.2) client for Node.js, with an optional **`eidas-csc/pades`** remote signing adapter for [`node-pades`](https://www.npmjs.com/package/node-pades).

Works standalone for **any** remote signature format (**PAdES**, **CAdES**, **XAdES**, **JAdES**) with European QTSPs (SCAL2, QES / QSeal, OTP/push, OAuth2, and multi-document batch signing with a single SAD).

## Installation

```bash
# Standalone CSC API v2 client (zero dependencies)
npm install eidas-csc

# With optional PAdES PDF remote signing bridge (eidas-csc/pades)
npm install eidas-csc node-pades
```

Requires Node.js `>= 20.0.0`.

## Quick Start 1: Standalone CSC API v2 Client (CAdES / XAdES / JAdES / any hash)

```ts
import { CscClient } from 'eidas-csc';

const csc = new CscClient({
    baseUrl: 'https://rssp.example.com/csc/v2',
    accessToken: async () => await getOAuthAccessToken(),
});

const { credentialIDs } = await csc.credentialsList();
const info = await csc.credentialsInfo({ credentialID: credentialIDs[0]!, certificates: 'chain' });

const { SAD } = await csc.credentialsAuthorize({
    credentialID: credentialIDs[0]!,
    numSignatures: 1,
    hashes: [digestBase64],
    hashAlgorithmOID: '2.16.840.1.101.3.4.2.1', // SHA-256
    PIN: userPin,
    OTP: userOtp,
});

const { signatures } = await csc.signaturesSignHash({
    credentialID: credentialIDs[0]!,
    SAD,
    hashes: [digestBase64],
    hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
    signAlgo: '1.2.840.113549.1.1.11', // sha256WithRSAEncryption
});
```

## Quick Start 2: Single-Call PAdES Signing (`eidas-csc/pades`)

```ts
import { readFileSync, writeFileSync } from 'node:fs';
import { signPdf } from 'node-pades';
import { CscClient } from 'eidas-csc';
import { createCscSigner } from 'eidas-csc/pades';

const csc = new CscClient({
    baseUrl: 'https://rssp.example.com/csc/v2',
    accessToken: async () => await getOAuthAccessToken(),
});

const signer = createCscSigner({
    client: csc,
    credentialID: 'cred-12345',
    pin: process.env.QSEAL_PIN,
});

const signedPdf = await signPdf(readFileSync('document.pdf'), {
    signer,
    level: 'B-LTA',
    tsa: { url: 'https://tsa.example.com/tsp' },
});

writeFileSync('document-signed.pdf', signedPdf);
```

## Quick Start 3: Stateless Two-Step SCAL2 & Multi-PDF Batch Signing (`eidas-csc/pades`)

Sign **1 or N PDFs with a single OTP / OAuth2 SCAL2 authorization** across HTTP requests or microservices:

```ts
import { CscClient } from 'eidas-csc';
import { prepareCscBatch, finalizeCscBatch } from 'eidas-csc/pades';

const csc = new CscClient({
    baseUrl: 'https://rssp.example.com/csc/v2',
    accessToken: userAccessToken,
});

// Phase 1 (POST /sign/prepare)
const { preparedPdfs, state, authorizeRequest } = await prepareCscBatch(
    [
        { pdf: contractPdf, options: { reason: 'Contract approval', reserveTsaSpace: true } },
        { pdf: annexPdf, options: { reason: 'Annex approval', reserveTsaSpace: true } },
    ],
    { client: csc, credentialID: 'cred-12345' },
);

await csc.credentialsSendOTP({ credentialID: 'cred-12345' });

// Phase 2 (POST /sign/finalize — after user submits PIN + OTP)
const { SAD } = await csc.credentialsAuthorize({
    ...authorizeRequest,
    PIN: userPin,
    OTP: userOtp,
});

const signedPdfs = await finalizeCscBatch(preparedPdfs, state, {
    client: csc,
    sad: SAD,
    level: 'B-LTA',
    tsa: { url: 'https://tsa.example.com/tsp' },
});
```

## Features

- **Zero runtime dependencies** (uses native Node.js 20+ `fetch` & `node:crypto` `X509Certificate`)
- **Complete CSC API v2.0 / v2.2 client**: `info`, `auth/login`, `auth/revoke`, `credentials/list`, `credentials/info`, `credentials/sendOTP`, `credentials/authorize`, `credentials/extendTransaction`, `signatures/signHash` (sync & async `operationMode: 'A'`), `signatures/signDoc`, `signatures/signPolling` (normative `requestID` & HTTP `202`), and `signatures/timestamp`
- **OAuth2 + PKCE (`S256`) SCAL2 Helpers**: `generatePkcePair()`, `generateOAuth2State()`, `buildOAuth2AuthorizeUrl()` (`scope=service` & `scope=credential`, optional `strictCscV2`), `exchangeOAuth2Code()`, `refreshOAuth2Token()`, `revokeOAuth2Token()` (RFC 7009), and `useCredentialToken` support (signing without `SAD` per CSC v2 §8.2)
- **Optional `eidas-csc/pades` bridge**: `createCscSigner`, `createCscTsaClient` (CSC `/signatures/timestamp` with hex nonce & RFC 3161 verification), `prepareCscBatch`, `finalizeCscBatch` with pre-flight `key.status`/`cert.status`/`multisign` validation, pre-`signHash` SHA-256/`ByteRange` & `SignedAttributes` integrity verification, and `precomputedSignatures` retry recovery
- **Built-in CI Mock (`eidas-csc/testing`)**: `createMockCscFetch()` zero-dependency in-memory CSC v2 RSSP + `/oauth2/token` for Vitest/Jest tests without live QTSP credentials
- **Modern algorithms**: RSA PKCS#1 v1.5, RSA-PSS (with `signAlgoParams`), ECDSA (DER or IEEE P1363), Ed25519, Ed448
- **Hardened HTTP transport**: HTTPS-only by default, redirect blocking, CRLF-safe Bearer token validation, timeout covering full body streaming, bounded response size, and typed `CscError`

## License

MIT

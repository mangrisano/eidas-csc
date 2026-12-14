# @node-pades/csc

Zero-dependency **CSC API v2** (Cloud Signature Consortium) client and **PAdES** remote signing adapter for [`node-pades`](https://www.npmjs.com/package/node-pades).

Designed for **eIDAS QES / QSeal** remote signing with European QTSPs (SCAL2, OTP/push, OAuth2, and multi-document batch signing with a single SAD).

## Installation

```bash
npm install node-pades @node-pades/csc
```

Requires Node.js `>= 20.0.0` and `node-pades >= 0.6.0`.

## Quick Start 1: Single-Call Signing (`createCscSigner`)

Ideal for **QSeal** (automatic server-side signing) or interactive PIN/OTP signing:

```ts
import { readFileSync, writeFileSync } from 'node:fs';
import { signPdf } from 'node-pades';
import { CscClient, createCscSigner } from '@node-pades/csc';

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

## Quick Start 2: Stateless Two-Step SCAL2 & Batch Signing (`prepareCscBatch` / `finalizeCscBatch`)

Sign **1 or N PDFs with a single OTP / OAuth2 SCAL2 authorization** across HTTP requests or microservices:

```ts
import { CscClient, prepareCscBatch, finalizeCscBatch } from '@node-pades/csc';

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

// Trigger OTP delivery (if explicit OTP mode) and persist `preparedPdfs` + `JSON.stringify(state)`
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

- **Zero runtime dependencies** (uses native Node.js 20+ `fetch`)
- **Full CSC API v2.0 / v2.2 client**: `info`, `credentials/list`, `credentials/info`, `credentials/sendOTP`, `credentials/authorize`, `signatures/signHash`
- **Modern algorithms**: RSA PKCS#1 v1.5, RSA-PSS (with `signAlgoParams`), ECDSA (DER or IEEE P1363), Ed25519, Ed448
- **Hardened HTTP transport**: HTTPS-only by default, redirect blocking, timeout via `AbortController`, bounded response size, and typed `CscError` (`cscError`, `httpStatus`, `retryable`)

## License

MIT

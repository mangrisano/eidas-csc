import { execFileSync } from 'node:child_process';
import { constants as cryptoConstants, privateEncrypt, sign as cryptoSign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { signPdf, verifyPdf } from 'node-pades';
import { CscClient, CscError } from '../src/index.js';
import { createCscSigner, finalizeCscBatch, prepareCscBatch } from '../src/pades.js';

interface TestCerts {
    dir: string;
    rootCertPem: string;
    rootCertB64: string;
    rsaCertPem: string;
    rsaCertB64: string;
    rsaKeyPem: string;
    ecCertPem: string;
    ecCertB64: string;
    ecKeyPem: string;
    edCertPem: string;
    edCertB64: string;
    edKeyPem: string;
}

function createMinimalPdf(label = 'Hello CSC v2!'): Buffer {
    const objects = [
        '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
        '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
        '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
        `4 0 obj\n<< /Length ${label.length + 33} >>\nstream\nBT /F1 16 Tf 50 750 Td (${label}) Tj ET\nendstream\nendobj\n`,
        '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    ];
    let pdf = '%PDF-1.7\n';
    const offsets: number[] = [0];
    for (const obj of objects) {
        offsets.push(Buffer.byteLength(pdf, 'latin1'));
        pdf += obj;
    }
    const xrefOffset = Buffer.byteLength(pdf, 'latin1');
    pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= objects.length; i++) {
        pdf += `${String(offsets[i]!).padStart(10, '0')} 00000 n \n`;
    }
    pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    return Buffer.from(pdf, 'latin1');
}

function pemToBase64Der(pem: string): string {
    return pem.replace(/-----BEGIN [^-]+-----/g, '').replace(/-----END [^-]+-----/g, '').replace(/\s+/g, '');
}

function createTestPki(): TestCerts {
    const dir = mkdtempSync(join(tmpdir(), 'node-pades-csc-'));
    const p = (f: string) => join(dir, f);
    const ssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });

    writeFileSync(
        p('ca.cnf'),
        `[v3_ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[v3_signer]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature, nonRepudiation
subjectKeyIdentifier = hash
`,
    );

    ssl(['genrsa', '-out', p('root.key'), '2048']);
    ssl([
        'req', '-x509', '-new', '-key', p('root.key'), '-sha256', '-days', '365',
        '-subj', '/CN=CSC Test Root CA', '-extensions', 'v3_ca', '-config', p('ca.cnf'), '-out', p('root.crt'),
    ]);

    const issue = (name: string, genArgs: string[], cn: string) => {
        ssl(genArgs);
        ssl(['req', '-new', '-key', p(`${name}.key`), '-subj', `/CN=${cn}`, '-out', p(`${name}.csr`)]);
        ssl([
            'x509', '-req', '-in', p(`${name}.csr`), '-CA', p('root.crt'), '-CAkey', p('root.key'),
            '-CAcreateserial', '-days', '365', '-extfile', p('ca.cnf'), '-extensions', 'v3_signer', '-out', p(`${name}.crt`),
        ]);
    };

    issue('rsa', ['genrsa', '-out', p('rsa.key'), '2048'], 'CSC RSA Signer');
    issue('ec', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', p('ec.key')], 'CSC ECDSA Signer');
    issue('ed', ['genpkey', '-algorithm', 'ED25519', '-out', p('ed.key')], 'CSC Ed25519 Signer');

    const rootCertPem = readFileSync(p('root.crt'), 'utf8');
    const rsaCertPem = readFileSync(p('rsa.crt'), 'utf8');
    const ecCertPem = readFileSync(p('ec.crt'), 'utf8');
    const edCertPem = readFileSync(p('ed.crt'), 'utf8');

    return {
        dir,
        rootCertPem,
        rootCertB64: pemToBase64Der(rootCertPem),
        rsaCertPem,
        rsaCertB64: pemToBase64Der(rsaCertPem),
        rsaKeyPem: readFileSync(p('rsa.key'), 'utf8'),
        ecCertPem,
        ecCertB64: pemToBase64Der(ecCertPem),
        ecKeyPem: readFileSync(p('ec.key'), 'utf8'),
        edCertPem,
        edCertB64: pemToBase64Der(edCertPem),
        edKeyPem: readFileSync(p('ed.key'), 'utf8'),
    };
}

/**
 * In-memory mock CSC API v2 RSSP (Remote Signing Service Provider) enforcing SCAL2 hash binding.
 */
function createMockCscFetch(pki: TestCerts): typeof fetch {
    const validSads = new Map<string, { credentialID: string; hashes: string[] }>();
    let sadCounter = 0;

    const creds: Record<string, { certB64: string; keyPem: string; algos: string[]; len: number }> = {
        'cred-rsa': {
            certB64: pki.rsaCertB64,
            keyPem: pki.rsaKeyPem,
            algos: ['1.2.840.113549.1.1.11', '1.2.840.113549.1.1.10'],
            len: 2048,
        },
        'cred-ec': {
            certB64: pki.ecCertB64,
            keyPem: pki.ecKeyPem,
            algos: ['1.2.840.10045.4.3.2'],
            len: 256,
        },
        'cred-ed': {
            certB64: pki.edCertB64,
            keyPem: pki.edKeyPem,
            algos: ['1.3.101.112'],
            len: 256,
        },
    };

    const jsonResp = (data: unknown, status = 200) =>
        new Response(JSON.stringify(data), {
            status,
            headers: { 'Content-Type': 'application/json' },
        });

    // DigestInfo prefix for SHA-256 (RFC 8017 §9.2)
    const SHA256_DIGEST_INFO_PREFIX = Buffer.from('3031300d060960864801650304020105000420', 'hex');

    return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
        const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
        const path = url.pathname.replace(/^\/csc\/v2\//, '');
        const body = init?.body ? JSON.parse(String(init.body)) : {};
        const auth = (init?.headers as Record<string, string> | undefined)?.['Authorization'];

        if (path === 'info') {
            return jsonResp({
                specs: '2.0.0.2',
                name: 'Mock QTSP',
                region: 'IT',
                lang: 'en-US',
                authType: ['oauth2code'],
                methods: [
                    'info',
                    'credentials/list',
                    'credentials/info',
                    'credentials/sendOTP',
                    'credentials/authorize',
                    'signatures/signHash',
                ],
            });
        }

        if (auth !== 'Bearer valid-token') {
            return jsonResp({ error: 'unauthorized_client', error_description: 'Invalid Bearer token' }, 401);
        }

        if (path === 'credentials/list') {
            return jsonResp({ credentialIDs: Object.keys(creds) });
        }

        if (path === 'credentials/info') {
            const c = creds[body.credentialID];
            if (!c) return jsonResp({ error: 'invalid_request', error_description: 'Unknown credentialID' }, 400);
            return jsonResp({
                credentialID: body.credentialID,
                key: { status: 'enabled', algo: c.algos, len: c.len },
                cert: { status: 'valid', certificates: [c.certB64, pki.rootCertB64] },
                SCAL: '2',
                multisign: 10,
            });
        }

        if (path === 'credentials/sendOTP') {
            return new Response(null, { status: 204 });
        }

        if (path === 'credentials/authorize') {
            if (body.OTP !== '123456') {
                return jsonResp({ error: 'invalid_otp', error_description: 'Wrong or missing OTP code' }, 400);
            }
            const sad = `SAD-${++sadCounter}`;
            validSads.set(sad, { credentialID: body.credentialID, hashes: body.hashes ?? [] });
            return jsonResp({ SAD: sad, expiresIn: 300 });
        }

        if (path === 'signatures/signHash') {
            const sadEntry = validSads.get(body.SAD);
            if (
                !sadEntry ||
                sadEntry.credentialID !== body.credentialID ||
                JSON.stringify(sadEntry.hashes) !== JSON.stringify(body.hashes)
            ) {
                return jsonResp({ error: 'invalid_sad', error_description: 'SAD does not match hashes' }, 400);
            }
            validSads.delete(body.SAD);
            const c = creds[body.credentialID]!;
            const sigs: string[] = (body.hashes as string[]).map((hB64) => {
                const payload = Buffer.from(hB64, 'base64');
                if (body.signAlgo === '1.2.840.113549.1.1.11') {
                    // RSA PKCS#1 v1.5 over pre-hashed SHA-256 DigestInfo
                    const sig = privateEncrypt(
                        { key: c.keyPem, padding: cryptoConstants.RSA_PKCS1_PADDING },
                        Buffer.concat([SHA256_DIGEST_INFO_PREFIX, payload]),
                    );
                    return sig.toString('base64');
                }
                if (body.signAlgo === '1.3.101.112') {
                    // PureEdDSA Ed25519 signs raw SignedAttributes directly
                    return cryptoSign(null, payload, c.keyPem).toString('base64');
                }
                if (body.signAlgo === '1.2.840.10045.4.3.2') {
                    // ECDSA P-256 over pre-hash — return IEEE P1363 raw (64 bytes) like Azure/QTSPs
                    // Use Node's createSign? No, payload is already SHA-256 digest — sign via key with dsaEncoding:'ieee-p1363'
                    // Note: Node cryptoSign requires unhashed data; we sign with a helper only for ECDSA in real tests?
                    // Actually for testing raw pre-hash ECDSA we can sign via OpenSSL pkeyutl -sign -pkeyopt digest:sha256!
                    const tmpIn = join(pki.dir, 'ec-hash.bin');
                    const tmpOut = join(pki.dir, 'ec-sig.der');
                    writeFileSync(tmpIn, payload);
                    execFileSync('openssl', [
                        'pkeyutl', '-sign', '-in', tmpIn, '-inkey', join(pki.dir, 'ec.key'), '-out', tmpOut,
                    ]);
                    return readFileSync(tmpOut).toString('base64');
                }
                throw new Error(`Mock RSSP unsupported signAlgo ${body.signAlgo}`);
            });
            return jsonResp({ signatures: sigs });
        }

        return jsonResp({ error: 'not_found' }, 404);
    }) as typeof fetch;
}

describe('eidas-csc', () => {
    let pki: TestCerts;
    let mockFetch: typeof fetch;
    let client: CscClient;

    beforeAll(() => {
        pki = createTestPki();
        mockFetch = createMockCscFetch(pki);
        client = new CscClient({
            baseUrl: 'https://mock-qtsp.example.com/csc/v2',
            accessToken: async () => 'valid-token',
            fetchFn: mockFetch,
        });
    });

    afterAll(() => {
        rmSync(pki.dir, { recursive: true, force: true });
    });

    it('discovers RSSP info, lists credentials, sends OTP, and enforces HTTPS & typed CscError', async () => {
        expect(() => new CscClient({ baseUrl: 'http://insecure.example.com/csc/v2' })).toThrow(CscError);

        const info = await client.info();
        expect(info.specs).toBe('2.0.0.2');
        expect(info.methods).toContain('signatures/signHash');

        const list = await client.credentialsList();
        expect(list.credentialIDs).toEqual(['cred-rsa', 'cred-ec', 'cred-ed']);

        await expect(client.credentialsSendOTP({ credentialID: 'cred-rsa' })).resolves.toBeUndefined();

        await expect(
            client.credentialsAuthorize({
                credentialID: 'cred-rsa',
                numSignatures: 1,
                hashes: [Buffer.alloc(32).toString('base64')],
                hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
                OTP: '000000',
            }),
        ).rejects.toSatisfy(
            (e: unknown) => e instanceof CscError && e.code === 'CSC_API_ERROR' && e.cscError === 'invalid_otp',
        );

        // Invalid Bearer token with CRLF MUST be rejected without leaking the secret in error message
        const badTokenClient = new CscClient({
            baseUrl: 'https://mock-qtsp.example.com/csc/v2',
            accessToken: 'super-secret-tok\r\nen',
            fetchFn: mockFetch,
        });
        await expect(badTokenClient.credentialsList()).rejects.toSatisfy(
            (e: unknown) =>
                e instanceof CscError &&
                e.code === 'CSC_CONFIGURATION_ERROR' &&
                !e.message.includes('super-secret-tok'),
        );
    });

    it('signs and verifies PDFs end-to-end with createCscSigner (RSA, ECDSA, and Ed25519)', async () => {
        const pdf = createMinimalPdf('Single-call CSC');

        // 1. RSA PKCS#1 v1.5
        const rsaSigner = createCscSigner({ client, credentialID: 'cred-rsa', otp: '123456' });
        const rsaPdf = await signPdf(pdf, { signer: rsaSigner, level: 'B-B' });
        const rsaRes = verifyPdf(rsaPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(rsaRes.valid).toBe(true);
        expect(rsaRes.status).toBe('TOTAL_PASSED');

        // 2. ECDSA P-256
        const ecSigner = createCscSigner({ client, credentialID: 'cred-ec', otp: '123456' });
        const ecPdf = await signPdf(pdf, { signer: ecSigner, level: 'B-B' });
        expect(verifyPdf(ecPdf, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        // 3. Ed25519 (PureEdDSA — sends SignedAttributes directly)
        const edSigner = createCscSigner({ client, credentialID: 'cred-ed', otp: '123456' });
        const edPdf = await signPdf(pdf, { signer: edSigner, level: 'B-B' });
        expect(verifyPdf(edPdf, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');
    });

    it('signs a multi-document batch with a single SCAL2 OTP/SAD across JSON state serialization', async () => {
        const pdf1 = createMinimalPdf('Contract #1');
        const pdf2 = createMinimalPdf('Annex #2');

        // Phase 1: prepare batch
        const { preparedPdfs, state, authorizeRequest } = await prepareCscBatch(
            [
                { pdf: pdf1, options: { reason: 'Contract approval' } },
                { pdf: pdf2, options: { reason: 'Annex approval' } },
            ],
            { client, credentialID: 'cred-rsa' },
        );

        expect(authorizeRequest.numSignatures).toBe(2);
        expect(authorizeRequest.hashes).toHaveLength(2);

        // Simulate persisting state in Redis / SQL
        const restoredState = JSON.parse(JSON.stringify(state));

        // Security test: tampered hashesBase64 MUST fail BEFORE calling signatures/signHash (never burns SAD!)
        let signHashCalled = false;
        const tamperedState = {
            ...restoredState,
            hashesBase64: [Buffer.alloc(32, 0xaa).toString('base64'), restoredState.hashesBase64[1]],
        };
        await expect(
            finalizeCscBatch(preparedPdfs, tamperedState, {
                client: {
                    async signaturesSignHash() {
                        signHashCalled = true;
                        throw new Error('should not be called');
                    },
                },
                sad: 'SAD-NEVER-USED',
            }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.code === 'CSC_BATCH_MISMATCH');
        expect(signHashCalled).toBe(false);

        // Phase 2: authorize once with SCAL2 OTP -> single SAD -> sign both PDFs
        const { SAD } = await client.credentialsAuthorize({
            ...authorizeRequest,
            OTP: '123456',
        });

        const signedPdfs = await finalizeCscBatch(preparedPdfs, restoredState, {
            client,
            sad: SAD,
            level: 'B-B',
        });

        expect(signedPdfs).toHaveLength(2);
        for (const signed of signedPdfs) {
            const res = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
            expect(res.valid).toBe(true);
            expect(res.status).toBe('TOTAL_PASSED');
        }

        // Negative test: mismatched PDF count throws CSC_BATCH_MISMATCH
        await expect(
            finalizeCscBatch([preparedPdfs[0]!], restoredState, { client, sad: 'SAD-X' }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.code === 'CSC_BATCH_MISMATCH');

        // Recovery test: transient TSA failure preserves err.signatures so retry succeeds via precomputedSignatures without re-authorizing SAD
        const { SAD: sadForRecovery } = await client.credentialsAuthorize({
            ...authorizeRequest,
            OTP: '123456',
        });
        let recoveredSigs: string[] | undefined;
        try {
            await finalizeCscBatch(preparedPdfs, restoredState, {
                client,
                sad: sadForRecovery,
                level: 'B-T',
                tsa: {
                    async getTimestampToken() {
                        throw new Error('TSA temporarily unreachable');
                    },
                },
            });
        } catch (err) {
            expect(err).toBeInstanceOf(CscError);
            recoveredSigs = (err as CscError).signatures;
        }
        expect(recoveredSigs).toHaveLength(2);
        const recoveredPdfs = await finalizeCscBatch(preparedPdfs, restoredState, {
            precomputedSignatures: recoveredSigs,
            level: 'B-B',
        });
        expect(recoveredPdfs).toHaveLength(2);
        expect(verifyPdf(recoveredPdfs[0]!, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');
    });

    it('supports OAuth2 + PKCE SCAL2 helpers, pre-flight multisign/key/cert validation, and eidas-csc/testing mock RSSP', async () => {
        const {
            buildOAuth2AuthorizeUrl,
            exchangeOAuth2Code,
            generateOAuth2State,
            generatePkcePair,
            refreshOAuth2Token,
        } = await import('../src/index.js');
        const { createMockCscFetch: createPublicMockFetch } = await import('../src/testing.js');

        // 1. OAuth2 PKCE + SCAL2 authorize URL builder
        const pkce = generatePkcePair();
        expect(pkce.codeVerifier.length).toBeGreaterThanOrEqual(43);
        expect(pkce.codeChallengeMethod).toBe('S256');
        const stateToken = generateOAuth2State();
        const sampleHash = Buffer.alloc(32, 0xab).toString('base64');

        const authUrlStr = buildOAuth2AuthorizeUrl({
            authorizeUrl: 'https://qtsp.example.eu/oauth2/authorize',
            clientId: 'my-saas-app',
            redirectUri: 'https://app.example.eu/cb',
            scope: 'credential',
            state: stateToken,
            codeChallenge: pkce.codeChallenge,
            credentialID: 'cred-rsa',
            numSignatures: 1,
            hashes: [sampleHash],
            hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
        });
        const authUrl = new URL(authUrlStr);
        expect(authUrl.searchParams.get('scope')).toBe('credential');
        expect(authUrl.searchParams.get('code_challenge')).toBe(pkce.codeChallenge);
        expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
        expect(authUrl.searchParams.get('hashes')).toBe(Buffer.alloc(32, 0xab).toString('base64url'));

        // HTTPS enforced on OAuth2 URLs
        expect(() =>
            buildOAuth2AuthorizeUrl({
                authorizeUrl: 'http://insecure.example.eu/oauth2/authorize',
                clientId: 'app',
                redirectUri: 'https://app/cb',
                scope: 'service',
            }),
        ).toThrow(CscError);

        // 2. Public eidas-csc/testing mock RSSP (with PKCE validation, credentialAccessToken, multisign=1, disabled key)
        const pubMockFetch = createPublicMockFetch({
            expectedAccessToken: 'oauth-token-123',
            expectedAuthCode: 'auth-code-xyz',
            expectedCodeChallenge: pkce.codeChallenge,
            credentialAccessToken: 'oauth-cred-token-999',
            expectedOtp: '654321',
            credentials: [
                {
                    credentialID: 'cred-limit-1',
                    certificate: pki.rsaCertPem,
                    certificateChain: [pki.rootCertPem],
                    privateKeyPem: pki.rsaKeyPem,
                    multisign: 1,
                },
                {
                    credentialID: 'cred-disabled',
                    certificate: pki.rsaCertPem,
                    privateKeyPem: pki.rsaKeyPem,
                    keyStatus: 'disabled',
                },
            ],
        });

        const tokenRes = await exchangeOAuth2Code({
            tokenUrl: 'https://qtsp.example.eu/oauth2/token',
            clientId: 'my-saas-app',
            code: 'auth-code-xyz',
            redirectUri: 'https://app.example.eu/cb',
            codeVerifier: pkce.codeVerifier,
            fetchFn: pubMockFetch,
        });
        expect(tokenRes.accessToken).toBe('oauth-token-123');
        expect(tokenRes.refreshToken).toBe('mock-refresh-token');

        const refreshed = await refreshOAuth2Token({
            tokenUrl: 'https://qtsp.example.eu/oauth2/token',
            clientId: 'my-saas-app',
            refreshToken: tokenRes.refreshToken!,
            fetchFn: pubMockFetch,
        });
        expect(refreshed.accessToken).toBe('oauth-token-123');

        const pubClient = new CscClient({
            baseUrl: 'https://qtsp.example.eu/csc/v2',
            accessToken: tokenRes.accessToken,
            fetchFn: pubMockFetch,
        });

        // Pre-flight multisign=1 MUST reject a 2-PDF batch before preparing/authorizing
        const pdf = createMinimalPdf('Multisign check');
        await expect(
            prepareCscBatch([pdf, pdf], { client: pubClient, credentialID: 'cred-limit-1' }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.code === 'CSC_BATCH_MISMATCH');

        // Pre-flight disabled key MUST fail fast
        await expect(
            prepareCscBatch([pdf], { client: pubClient, credentialID: 'cred-disabled' }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.code === 'CSC_CONFIGURATION_ERROR');

        // Single PDF succeeds end-to-end with eidas-csc/testing mock (both OTP+SAD and OAuth2 scope=credential without SAD)
        const singleSigner = createCscSigner({ client: pubClient, credentialID: 'cred-limit-1', otp: '654321' });
        const signedViaMock = await signPdf(pdf, { signer: singleSigner, level: 'B-B' });
        expect(verifyPdf(signedViaMock, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        const credScopedClient = new CscClient({
            baseUrl: 'https://qtsp.example.eu/csc/v2',
            accessToken: 'oauth-cred-token-999',
            fetchFn: pubMockFetch,
        });
        const credTokenSigner = createCscSigner({
            client: credScopedClient,
            credentialID: 'cred-limit-1',
            useCredentialToken: true,
        });
        const signedViaCredToken = await signPdf(pdf, { signer: credTokenSigner, level: 'B-B' });
        expect(verifyPdf(signedViaCredToken, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        // finalizeCscBatch with useCredentialToken: true (no SAD)
        const credBatch = await prepareCscBatch([pdf], { client: credScopedClient, credentialID: 'cred-limit-1' });
        const credBatchSigned = await finalizeCscBatch(credBatch.preparedPdfs, credBatch.state, {
            client: credScopedClient,
            useCredentialToken: true,
            level: 'B-B',
        });
        expect(verifyPdf(credBatchSigned[0]!, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        // Self-consistent state tampering (arbitrary signedAttrsSetDer + matching hashesBase64) MUST fail BEFORE signHash
        const { createHash } = await import('node:crypto');
        const fakeAttrs = Buffer.from('arbitrary-attacker-payload');
        const fakeHashB64 = createHash('sha256').update(fakeAttrs).digest('base64');
        let oracleCalled = false;
        const oracleState = {
            ...credBatch.state,
            hashesBase64: [fakeHashB64],
            items: [{ ...credBatch.state.items[0]!, signedAttrsSetDerBase64: fakeAttrs.toString('base64') }],
        };
        await expect(
            finalizeCscBatch(credBatch.preparedPdfs, oracleState, {
                client: {
                    async signaturesSignHash() {
                        oracleCalled = true;
                        throw new Error('must not be called');
                    },
                },
                useCredentialToken: true,
            }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.code === 'CSC_BATCH_MISMATCH');
        expect(oracleCalled).toBe(false);

        // Malformed base64 signature from RSSP MUST throw CSC_INVALID_RESPONSE
        await expect(
            finalizeCscBatch(credBatch.preparedPdfs, credBatch.state, {
                precomputedSignatures: ['not-valid-base64!!@@'],
            }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.code === 'CSC_INVALID_RESPONSE');

        // Wrong PKCE code_verifier MUST fail with CSC_API_ERROR (invalid_grant)
        await expect(
            exchangeOAuth2Code({
                tokenUrl: 'https://qtsp.example.eu/oauth2/token',
                clientId: 'my-saas-app',
                code: 'auth-code-xyz',
                redirectUri: 'https://app.example.eu/cb',
                codeVerifier: 'wrong-verifier',
                fetchFn: pubMockFetch,
            }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.cscError === 'invalid_grant');

        // Pre-flight revoked certificate MUST fail fast before calling authorize
        const revokedMock = createPublicMockFetch({
            credentials: [
                {
                    credentialID: 'cred-revoked',
                    certificate: pki.rsaCertPem,
                    privateKeyPem: pki.rsaKeyPem,
                    certStatus: 'revoked',
                },
            ],
        });
        const revokedClient = new CscClient({
            baseUrl: 'https://qtsp.example.eu/csc/v2',
            accessToken: 'mock-access-token',
            fetchFn: revokedMock,
        });
        await expect(
            prepareCscBatch([pdf], { client: revokedClient, credentialID: 'cred-revoked' }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.code === 'CSC_CONFIGURATION_ERROR');

        // Transport hardening: timeout -> CSC_TIMEOUT (retryable) and oversized body -> CSC_INVALID_RESPONSE
        const timeoutClient = new CscClient({
            baseUrl: 'https://qtsp.example.eu/csc/v2',
            timeoutMs: 25,
            fetchFn: ((_u: string | URL | Request, init?: RequestInit) =>
                new Promise((_res, rej) => {
                    init?.signal?.addEventListener('abort', () => {
                        const err = new Error('aborted');
                        err.name = 'AbortError';
                        rej(err);
                    });
                })) as typeof fetch,
        });
        await expect(timeoutClient.info()).rejects.toSatisfy(
            (e: unknown) => e instanceof CscError && e.code === 'CSC_TIMEOUT' && e.retryable === true,
        );

        const smallLimitClient = new CscClient({
            baseUrl: 'https://qtsp.example.eu/csc/v2',
            maxResponseBytes: 16,
            fetchFn: pubMockFetch,
        });
        await expect(smallLimitClient.info()).rejects.toSatisfy(
            (e: unknown) => e instanceof CscError && e.code === 'CSC_INVALID_RESPONSE',
        );
    });

    it('covers full CSC API v2.0/v2.2 endpoints: auth/login, auth/revoke, oauth2/revoke, strictCscV2, extendTransaction, timestamp + createCscTsaClient, signDoc, and async signPolling', async () => {
        const { buildOAuth2AuthorizeUrl, revokeOAuth2Token } = await import('../src/index.js');
        const { createCscTsaClient } = await import('../src/pades.js');
        const { createMockCscFetch: createPublicMockFetch } = await import('../src/testing.js');

        const fullMockFetch = createPublicMockFetch({
            expectedAccessToken: 'basic-session-tok',
            expectedOtp: '999999',
            basicAuth: { username: 'alice', password: 'secret-password' },
            credentials: [
                {
                    credentialID: 'cred-full',
                    certificate: pki.rsaCertPem,
                    certificateChain: [pki.rootCertPem],
                    privateKeyPem: pki.rsaKeyPem,
                },
            ],
        });

        // 1. auth/login (Basic Auth + refresh_token) & auth/revoke + oauth2/revoke
        const loginClient = new CscClient({
            baseUrl: 'https://qtsp.example.eu/csc/v2',
            fetchFn: fullMockFetch,
        });
        const loginRes = await loginClient.authLogin({
            username: 'alice',
            password: 'secret-password',
            rememberMe: true,
        });
        expect(loginRes.access_token).toBe('basic-session-tok');
        expect(loginRes.refresh_token).toBe('mock-refresh-token');

        const refreshLogin = await loginClient.authLogin({ refresh_token: loginRes.refresh_token });
        expect(refreshLogin.access_token).toBe('basic-session-tok');

        // Wrong Basic credentials -> 401
        await expect(
            loginClient.authLogin({ username: 'alice', password: 'wrong' }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.httpStatus === 401);

        const authedClient = new CscClient({
            baseUrl: 'https://qtsp.example.eu/csc/v2',
            accessToken: loginRes.access_token,
            fetchFn: fullMockFetch,
        });

        // 2. strictCscV2 OAuth2 validation:
        //    2a. scope=service without codeChallenge MUST throw
        expect(() =>
            buildOAuth2AuthorizeUrl({
                authorizeUrl: 'https://qtsp.example.eu/oauth2/authorize',
                clientId: 'app',
                redirectUri: 'https://app/cb',
                scope: 'service',
                strictCscV2: true,
            }),
        ).toThrow(/codeChallenge/);
        //    2b. hashes without hashAlgorithmOID (even with codeChallenge) MUST throw
        expect(() =>
            buildOAuth2AuthorizeUrl({
                authorizeUrl: 'https://qtsp.example.eu/oauth2/authorize',
                clientId: 'app',
                redirectUri: 'https://app/cb',
                scope: 'credential',
                credentialID: 'cred-full',
                numSignatures: 1,
                codeChallenge: 'valid-pkce-challenge',
                hashes: [Buffer.alloc(32).toString('base64')],
                strictCscV2: true,
            }),
        ).toThrow(/hashAlgorithmOID/);
        //    2c. valid strictCscV2 passes
        expect(() =>
            buildOAuth2AuthorizeUrl({
                authorizeUrl: 'https://qtsp.example.eu/oauth2/authorize',
                clientId: 'app',
                redirectUri: 'https://app/cb',
                scope: 'credential',
                credentialID: 'cred-full',
                numSignatures: 1,
                codeChallenge: 'valid-pkce-challenge',
                hashes: [Buffer.alloc(32).toString('base64')],
                hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
                strictCscV2: true,
            }),
        ).not.toThrow();

        // 3. credentials/extendTransaction (binding new hash per §11.9 Note 31) + async operationMode='A' + signatures/signPolling (202 JSON -> 200 completed)
        const sampleHash = Buffer.alloc(32, 0x42).toString('base64');
        const newHash = Buffer.alloc(32, 0x43).toString('base64');
        const { SAD: sad1 } = await authedClient.credentialsAuthorize({
            credentialID: 'cred-full',
            numSignatures: 1,
            hashes: [sampleHash],
            hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
            OTP: '999999',
        });
        const { SAD: sad2 } = await authedClient.credentialsExtendTransaction({
            credentialID: 'cred-full',
            hashes: [newHash],
            hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
            SAD: sad1,
        });
        expect(sad2).not.toBe(sad1);

        const asyncSign = await authedClient.signaturesSignHash({
            credentialID: 'cred-full',
            SAD: sad2,
            hashes: [newHash],
            hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
            signAlgo: '1.2.840.113549.1.1.11',
            operationMode: 'A',
        });
        expect(asyncSign.responseID).toBeDefined();

        // First poll returns HTTP 202 with {"error":"accepted_request"} -> { pending: true }
        const poll1 = await authedClient.signaturesSignPolling({ requestID: asyncSign.responseID });
        expect(poll1.pending).toBe(true);
        const poll2 = await authedClient.signaturesSignPolling({ requestID: asyncSign.responseID });
        expect(poll2.pending).toBeUndefined();
        expect(poll2.signatures).toHaveLength(1);

        // 4. signatures/signDoc (negative without SAD fails; positive with SAD & signatureQualifier succeeds)
        const docB64 = Buffer.from('%PDF-1.7 mock').toString('base64');
        await expect(
            authedClient.signaturesSignDoc({
                credentialID: 'cred-full',
                documents: [
                    {
                        document: docB64,
                        signature_format: 'P',
                        conformance_level: 'Ades-B-T',
                        signAlgo: '1.2.840.113549.1.1.11',
                    },
                ],
            }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.cscError === 'invalid_sad');

        const { SAD: sadDoc } = await authedClient.credentialsAuthorize({
            credentialID: 'cred-full',
            numSignatures: 1,
            hashes: [sampleHash],
            hashAlgorithmOID: '2.16.840.1.101.3.4.2.1',
            OTP: '999999',
        });
        const signDocRes = await authedClient.signaturesSignDoc({
            signatureQualifier: 'eu_eidas_qes',
            SAD: sadDoc,
            documents: [
                {
                    document: docB64,
                    signature_format: 'P',
                    conformance_level: 'Ades-B-T',
                    signAlgo: '1.2.840.113549.1.1.11',
                },
            ],
        });
        expect(signDocRes.DocumentWithSignature).toHaveLength(1);
        expect(signDocRes.DocumentWithSignature![0]).not.toBe(docB64);

        // 5. signatures/timestamp (enforces hex nonce per §11.13) + createCscTsaClient adapter
        const cscTsa = createCscTsaClient({ client: authedClient, verifyToken: false });
        const tstToken = await cscTsa.getTimestampToken(Buffer.alloc(32, 0x11), 'sha256');
        expect(tstToken.toString('utf8')).toContain('MOCK-TST:2.16.840.1.101.3.4.2.1:');

        // Non-hex nonce rejected by mock RSSP per CSC v2 §11.13
        await expect(
            authedClient.signaturesTimestamp({
                hash: Buffer.alloc(32).toString('base64'),
                hashAlgo: '2.16.840.1.101.3.4.2.1',
                nonce: 'not-hex+/',
            }),
        ).rejects.toSatisfy((e: unknown) => e instanceof CscError && e.cscError === 'invalid_request');

        // 6. auth/revoke & oauth2/revoke actually invalidate the token (subsequent call returns 401)
        await expect(
            authedClient.authRevoke({ token: loginRes.access_token, token_type_hint: 'access_token' }),
        ).resolves.toBeUndefined();
        await expect(authedClient.credentialsList()).rejects.toSatisfy(
            (e: unknown) => e instanceof CscError && e.httpStatus === 401,
        );
        await expect(
            revokeOAuth2Token({
                revokeUrl: 'https://qtsp.example.eu/oauth2/revoke',
                clientId: 'my-app',
                token: 'another-token',
                tokenTypeHint: 'refresh_token',
                fetchFn: fullMockFetch,
            }),
        ).resolves.toBeUndefined();
    });
});

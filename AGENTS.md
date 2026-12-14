# Repository Engineering & Workflow Rules (`eidas-csc` / `node-csc`)

These rules apply to every AI assistant (GitHub Copilot, Claude Code, etc.) working on this repository.

## 1. Architecture & Code Quality
- **Zero runtime dependencies**: use only Node.js `>= 20` built-ins (`node:crypto`, native `fetch`, etc.). Keep `node-pades` strictly as an optional `peerDependency` isolated in the `eidas-csc/pades` subpath (`src/pades.ts`).
- **SOLID, Design Patterns & Clean Code**: every new feature, fix, or refactor must follow SOLID principles, clean modular design, and avoid code duplication (share HTTP/URL helpers via `src/http.ts`).
- **TypeScript strictness**: keep `npm run typecheck` (`tsc --noEmit`), `npm test` (`vitest run`), and `npm run build` (`tsup` dual ESM + CJS + DTS for `index`, `pades`, and `testing`) passing with zero errors.
- **Formatting**: 4 spaces indentation, LF line endings, UTF-8 (`.editorconfig`).
- **Standards compliance**: adhere strictly to Cloud Signature Consortium (CSC) API v2.0 / v2.2 (normative `hashes` field, OAuth2 + PKCE `S256` §8.2, `scope=service` & `scope=credential` without `SAD`, PureEdDSA raw `SignedAttributes`), RFC 6750, and RFC 7636. Always fail closed before consuming a one-time `SAD` or OTP.

## 2. Mandatory Development Workflow (Features & Fixes)
1. **Dedicated branch**: always create a dedicated branch (`feat/...`, `fix/...`, `chore/...`) from `main`. Never implement directly on `main`.
2. **Implement + Test**: write focused tests covering happy paths, edge cases, and negative/security cases in `tests/`. Run `npm run typecheck && npm test && npm run build`.
3. **Pre-merge Multi-Agent Review (mandatory before merging into `main`)**:
   - Launch specialized review subagents in parallel:
     - **Security review**: `gpt-6.3-astra` (or best available security reviewer) — OAuth2/PKCE, token/secret leakage, SCAL2 hash binding, state tampering, DoS/timeouts.
     - **Domain / CSC API v2 & SOLID review**: `claude-opus-5.5` — CSC v2 conformance, PAdES bridge, design patterns, SOLID, clean code.
     - **Tests & Edge-Cases review**: `claude-opus-5.5` — regressions, flaky tests, mock fidelity (`eidas-csc/testing`), missing negative cases.
   - Fix all confirmed findings before merging.
4. **Commit & Merge**:
   - **Never include `Co-authored-by:` trailers** in commit messages.
   - Merge into `main` (`git merge --no-ff`) only when checks and pre-merge reviews are green, then delete the feature branch.
5. **Post-merge Multi-Agent Review (mandatory after merging into `main`)**:
   - Re-run the specialized review agents against `git diff HEAD~1..HEAD` on `main` to catch any residual regressions, bugs, or non-conformities.
6. **Release**:
   - Update `README.md` when public API or capabilities change.
   - Bump version in `package.json`, sync `package-lock.json`, commit, push `main`, and create a GitHub Release (`vX.Y.Z`) to trigger automatic npm publishing with Trusted Publisher & provenance (`.github/workflows/publish.yml`).

# Mark2 production deployment checklist

Updated: 2026-12-10

This checklist covers the API changes in `apps/api` and the React/Vite frontend in `apps/web`. It assumes Cloudflare Pages for the static frontend. The current Render API service is `mark2-api`, connected to `suryawebstudio/Mark2`, building from the root `Dockerfile`, and configured to auto-deploy commits to `main`. The frontend origin intended for production is `https://mark.suryawebstudio.in`; the API base is `https://api.suryawebstudio.in`.

## Current production blockers and setup gaps

- Render's `MARK_CORS_ORIGINS` must include the exact origin `https://mark.suryawebstudio.in`. A preflight from that origin currently returns no `Access-Control-Allow-Origin`, so browser API calls will fail until this is corrected and verified.
- There is no Mark2 Cloudflare Pages project or DNS record for `mark.suryawebstudio.in` yet. Create a separate Pages project and attach the custom domain before announcing the web release.
- Render's health-check path is currently unset. Set it to `/health/ready` so Render only routes traffic to an API instance with reachable PostgreSQL and Redis.
- The Render service has the expected production variable names configured. Review their values in Render without copying secrets into this repository. Preserve the existing CORS origins when adding the frontend origin.

## Before pushing the release branch

- [ ] Confirm the intended release commit contains the API CSRF response-token updates and logout refresh-token revocation in `apps/api/src/index.ts`, plus the React app and API client changes in `apps/web`.
- [ ] Review `git status` and `git diff`; stage only intended source and documentation files. Do not commit `.env`, credentials, build output, or unrelated changes.
- [x] `npm run typecheck` passes in the current worktree.
- [x] `npm --workspace=apps/web run build` passes in the current worktree. Vite reports a non-blocking `__dirname` config warning; record or resolve it if it becomes a release-gate failure.
- [x] `npm test` passes in the current worktree (162 tests).
- [ ] Run `npm run test:production-rehearsal` against the exact release commit. This builds the production Docker image and exercises readiness, migrations, authentication, CSRF, persistence, and graceful shutdown.
- [ ] Run `npm run security:release` against the exact release commit. Resolve any audit, secret-scan, SBOM, image-build, or HIGH/CRITICAL Trivy failure.
- [ ] Confirm the Docker build and rehearsal use the expected runtime. The Dockerfile and release-security workflow use Node 22, while `.nvmrc` pins local development to Node 24.22.1.
- [ ] Open a pull request from `feat/mark2-frontend` to `main`. Wait for the `MARK Release Security` workflow and other required checks to pass before merging.
- [ ] Keep the API and frontend changes on the same approved release commit. Render watches `main`; pushing only to the feature branch does not deploy the API.

## Prepare Render before merging to production

- [ ] In the `mark2-api` Render service, save the current environment configuration and confirm `NODE_ENV=production`, `DATABASE_URL`, `REDIS_URL`, `SESSION_SECRET`, and `CSRF_SECRET` are valid. Keep secret values in Render only.
- [ ] Confirm `MODEL_GATEWAY_PROVIDER`, `MODEL_GATEWAY_MODEL`, and `MODEL_GATEWAY_API_KEY` match the intended Gemini production setup. Keep the Gemini key server-side; never add it as a `VITE_` variable.
- [ ] Add `https://mark.suryawebstudio.in` to `MARK_CORS_ORIGINS`, preserving every existing allowed origin. Use exact HTTPS origins with no wildcard.
- [ ] Set Render's health-check path to `/health/ready`. Confirm `GET /health/live` is used only as liveness and `/health/ready` returns 200 when both PostgreSQL and Redis are reachable.
- [ ] Confirm database backups are current and the migration changes in the release are understood. The API applies pending migrations before accepting traffic.

## Deploy and verify the API

- [ ] Merge the approved pull request to `main`. Confirm Render starts a deploy for the expected merge commit; do not manually deploy a different branch or commit.
- [ ] Wait for the Render deploy to finish and the service to report healthy. Review deploy logs for migration errors, startup failures, and missing environment variables.
- [ ] Verify `curl -fsS https://api.suryawebstudio.in/health/live` and `curl -fsS https://api.suryawebstudio.in/health/ready` both return successfully.
- [ ] Verify the credentialed CORS preflight returns the exact origin and credentials header:

  ```bash
  curl -si -X OPTIONS 'https://api.suryawebstudio.in/v1/auth/session' \
    -H 'Origin: https://mark.suryawebstudio.in' \
    -H 'Access-Control-Request-Method: GET' \
    -H 'Access-Control-Request-Headers: content-type,x-csrf-token'
  ```

  Confirm the response includes `Access-Control-Allow-Origin: https://mark.suryawebstudio.in` and `Access-Control-Allow-Credentials: true`. A 204 response without the exact allow-origin header is not a pass.

- [ ] Verify the deployed API returns the CSRF token on register, login, refresh, and session responses. Confirm logout revokes the active refresh token.

## Publish the React frontend on Cloudflare Pages

- [ ] Create a dedicated Cloudflare Pages project for Mark2, connected to `suryawebstudio/Mark2` with `main` as the production branch. The existing Pages project is for `agency-automation-demo`; do not reuse it.
- [ ] Configure the monorepo build from repository root: build command `npm ci && npm --workspace=apps/web run build`; output directory `apps/web/dist`.
- [ ] Set the build-time variable `VITE_API_BASE_URL=https://api.suryawebstudio.in`. It is public browser configuration, not a place for secrets.
- [ ] Build a preview deployment and verify its assets load before attaching the production domain. For authenticated browser testing, allow the preview origin in Render CORS temporarily only if needed, then remove it after testing.
- [ ] Attach `mark.suryawebstudio.in` as the Pages custom domain and follow Cloudflare's DNS/TLS prompts. No DNS record for this hostname currently exists.
- [ ] Confirm HTTPS works on `https://mark.suryawebstudio.in`, the SPA route loads after refresh, and the deployed bundle points to `https://api.suryawebstudio.in` rather than localhost or the Vite proxy.
- [ ] Merge or promote the exact approved frontend commit to the Pages production branch only after the API and production CORS checks pass.

## Production smoke tests

- [ ] In a clean browser session, register a dedicated test account and confirm registration returns a CSRF token and establishes the trusted browser device.
- [ ] Sign out and sign back in from the same browser. Confirm the saved device ID supports the expected sign-in flow and the session restores after reload.
- [ ] Confirm a state-changing request without a CSRF header is rejected and the same request with the token succeeds.
- [ ] Confirm logout ends the session, refresh no longer succeeds with the revoked token, and a fresh login works.
- [ ] Smoke-test the live app against representative API-backed features: assistant conversation, tasks, knowledge, approvals, routines, connected devices, and status/observability views. Verify empty states when production has no records.
- [ ] Check the browser console and network panel for CORS errors, failed requests, mixed-content warnings, or unexpected 4xx/5xx responses. Review Render logs and readiness after the tests.
- [ ] Remove any temporary preview-origin CORS entry and confirm only approved production origins remain.

## Rollback

- [ ] Stop further rollout and save the Render deploy logs, Pages deployment URL, and incident time.
- [ ] If the frontend is faulty, roll Cloudflare Pages back to the last known-good production deployment.
- [ ] If the API is faulty, redeploy the last known-good Render commit or image. Roll back application code only if the database schema remains backward compatible.
- [ ] Do not run an unreviewed destructive down migration. If a migration is incompatible, follow `docs/production.md` backup and restore procedures before reverting application code.
- [ ] Recheck `/health/ready`, CORS, login/session/logout, and one representative read/write workflow after rollback. Record the release commit, migration version, user impact, and follow-up action.

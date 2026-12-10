# Mark2 brand and v0 design notes

## Current assets

- Product logo: none found in the repository or on the official SuryaWebStudio site.
- Temporary mark: plain text `MARK`, explicitly approved by the user on 2026-12-09. Replace it when the real Mark2 logo is supplied.
- Product imagery: none supplied; not required for this text-and-interface-led dashboard.

## Approved visual reference

The user provided a Pinterest pin described as a monochrome abstract particle-wave / sound-visualization artwork. The v0 interprets it as a near-black canvas with fine flowing white lines and restrained typography; it does not reuse or embed the pin artwork.

## Design read

- Artifact: responsive assistant workspace for interacting with Mark2's API.
- Audience: the Mark2 owner, using the assistant and its operational feature areas.
- Visual language: monochrome, atmospheric, minimal builder-tool interface.
- Mode: redesign-overhaul of the presentation, preserving Mark2 feature areas and API contracts.
- Dials: variance 5/10; motion 3/10; density 6/10; asset dependence 2/10; brand fidelity 7/10.

## v0 tokens

- Palette: near-black `#080909`, sidebar `#0a0b0b`, raised charcoal `#151616`, soft white `#eeefed`, quiet gray `#8a8d89`, optional muted green only for confirmed connection status.
- Typography: Manrope for interface text, DM Mono for system labels. Google Fonts are currently loaded by CSS; replace with local fonts if offline delivery is required.
- Spacing: 4px base with major gaps on an 8px rhythm.
- Radius: compact 7–10px controls; circular avatar and signal mark only.
- Elevation: hairline borders and very restrained shadow only around the composer and mobile navigation.
- Motion: short 150–220ms transitions; background wave is reduced-motion-aware and should not run continuously under reduced-motion settings.

## ReactBits component

- `apps/web/src/components/reactbits/Waves.tsx` and `Waves.css` are copied from ReactBits' official Waves TypeScript/CSS registry source: https://reactbits.dev/r/Waves-TS-CSS.
- ReactBits describes Waves as dense flowing lines that sway like silk and bend around the cursor. The v0 uses its monochrome line treatment behind the assistant welcome state.

## Protected product contracts

Keep the current Mark2 API feature areas: assistant/conversation, tasks, capabilities/tools, integrations, knowledge, analytics, routines, approvals, handoff, vision/security, connected devices, and observability. The authenticated app uses `/v1/auth/register`, `/v1/auth/login`, `/v1/auth/refresh`, and `/v1/auth/session`; API requests include cookies and state-changing calls include the CSRF header. Registration creates the first trusted web device, and its ID is remembered in browser local storage for later logins.

The browser build uses the Vite `/api` proxy in development. Production defaults to `https://api.suryawebstudio.in`; set `VITE_API_BASE_URL` at build time to override it. The API must be deployed with the CSRF response-token change in `apps/api/src/index.ts`. Render's `MARK_CORS_ORIGINS` must include the exact production frontend origin (for example, `https://mark.suryawebstudio.in`) before direct production browser requests can succeed. The tested origins currently do not receive an `Access-Control-Allow-Origin` response.

## Preview scope

The approved visual system now backs the real authenticated app. Navigation, chat, session restore, trusted-device login, OAuth connection/completion, knowledge search/ingest, task confirmation/cancellation/execution, approvals, routines, devices, security checks, and status views use the existing API routes. Empty states show when the API has no records; no activity counts or service records are fabricated.

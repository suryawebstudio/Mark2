# MARK Development

## Supported platform

- **Node.js**: v24.22.1 (see `.nvmrc`)
- **Package manager**: npm 11.19.1 (bundled with Node v24)
- **TypeScript**: ^5.6.0
- **Test runner**: tsx ^4.16.0

## Install dependencies

```bash
# Use the Node version pinned in .nvmrc
nvm use

# Clean install (node_modules is gitignored)
npm install
```

`npm install` uses npm workspaces (`packages/*` and `apps/*`) as declared in the root `package.json`. All workspace packages are private and resolve through their declared `@mark/*` names via the root `tsconfig.json` `paths` mapping.

## Scripts

| Script | Purpose |
|--------|---------|
| `npm run typecheck` | `tsc --noEmit` — typecheck every workspace package |
| `npm run build` | `tsc -b` — build all packages (declaration output to `dist/`, gitignored) |
| `npm run start:api` | `tsx apps/api/src/index.ts` — run the Express API |
| `npm run dev:web` | `vite --config apps/web/vite.config.ts` — dev web client |
| `npm run lint` | `eslint` on package and app sources |
| `npm test` | `tsx packages/testing/src/runner.ts` — run the MARK test suite |

## CI expectations

A clean checkout must:
1. `npm install` without architecture-specific failures.
2. `npm run typecheck` pass with zero errors.
3. `npm run build` pass without generated-file pollution (`dist/` is gitignored).
4. `npm test` pass (all suites green).
5. `npm run dev:web` / `vite build` succeed for the frontend.

CI must fail on type, lint, test, or build errors. Do not suppress errors with `|| true`.

## Workspace layout

- `packages/` — shared libraries (`@mark/*`)
- `apps/api` — Express backend (`@mark/api`)
- `apps/web` — React/Vite frontend (`@mark/web`)

Every package declares its own `package.json`, `tsconfig.json` (extending root), and `src/index.ts`.

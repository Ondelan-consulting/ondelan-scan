# Launch steps (Lead and Jean)

The GitHub repo is **public**. Do not publish the npm package until 2FA is on.

Ondelan Scan v0.1 ships as:

- npm CLI `ondelan-scan` (this repo, `packages/cli`)
- brochure at `https://ondelan.com/scan/` (ondelan.com, not this repo's GitHub Pages)
- Human-signed review and other consulting: [Ondelan Conseil](https://ondelan.com) (`hello@ondelan.com`). Brochure: `https://ondelan.com/scan/`

GitHub Pages publishes **only** `.github/pages-stub/` (a meta-refresh plus a link to `https://ondelan.com/scan/`). `apps/web` still builds in CI so the landing source stays green; it is **not** deployed. **Do not attach a CNAME.**

CI still runs `npm run build` (CLI + `apps/web`). npm publish is still a git tag, not this agent.

## 0. Accounts you need

- GitHub: `Ondelan-consulting/ondelan-scan` (public)
- npmjs.com account or org
- DNS for `ondelan.com` (wherever the zone lives today). The brochure is already on that host at `/scan/`.
- Consulting and reviews: [Ondelan Conseil](https://ondelan.com) (`hello@ondelan.com`). Do not add Stripe Payment Links or fixed-price CTAs to this repo.
- Google account with Firebase: **later**, only if you add Cloud Functions. Do not deploy Hosting. Do not point GitHub Pages at a custom domain.

## 1. npm account / org with 2FA, then publish

1. Create an npm user (or an org `ondelan`) at https://www.npmjs.com/signup
2. Enable **2FA** (account settings → two-factor authentication). Required for publish.
3. If you want the package owned by an org:
   - Create org `ondelan`
   - `npm login`
   - Add the package under that org later with `npm publish --access public` from a package name `@ondelan/scan` only if you rename. **v0.1 uses the unscoped name `ondelan-scan`.** Claim it before someone else does.
4. From a clean checkout of `main`:

   ```bash
   git pull origin main
   npm ci
   npm test
   npm run build
   cd packages/cli
   npm pack --dry-run    # confirm dist/, README, LICENSE, NOTICE, skills
   ```

5. Verify:

   ```bash
   npm view ondelan-scan
   npx ondelan-scan@0.1.0 --version
   npx ondelan-scan@0.1.0 --list-checks
   ```

6. **Trusted publishing (preferred) + provenance.** Do not put an npm token in GitHub Actions.
   - On npmjs.com: enable **2FA**, then **Trusted Publisher** for GitHub Actions: repository `Ondelan-consulting/ondelan-scan`, workflow file `release.yml`, environment empty unless you add one.
   - Docs: https://docs.npmjs.com/trusted-publishers
   - After that, publish by **git tag** (see below), not `npm publish` from a laptop. The workflow runs `npm publish --access public --provenance` with `id-token: write`.
   - First publish still needs you to **claim the name** `ondelan-scan` (create the package once if trusted publishing requires an existing package: `npm publish` from your laptop with 2FA **once**, then switch to tags).
   - **Jean** enables trusted publishing and the GitHub Marketplace listing. This agent does not.

7. **Lightweight tags (Lead)** — this agent does not create tags

   Draft notes: [docs/releases/v0.1.0.md](releases/v0.1.0.md). After review, **Lead** creates lightweight tags. **`v0.1.0` first, then `v0`:**

   ```bash
   git checkout main
   git pull
   git tag v0.1.0
   git tag v0 v0.1.0
   git push origin v0.1.0
   git push origin v0
   ```

   `v0` is the moving major tag for `uses: Ondelan-consulting/ondelan-scan@v0`. The Release workflow matches semver tags such as `v0.2.5`, not floating `v0`, so moving `v0` does not start a publish. Protect tags in GitHub (Settings → Rules) so only Lead can push `v*`. Actions are pinned by commit SHA (S21 / Trivy-class supply chain).

If `ondelan-scan` is taken, stop and rename (for example `@ondelan/scan`) in `packages/cli/package.json` `name` and the README install line, then publish.

**Do not publish from this agent.** Jean publishes.

## 2. GitHub Pages (redirect stub only)

1. Settings → Pages → **Source: GitHub Actions**. Do this before or right after merging the Pages workflow. This agent does not change repo settings.
2. Merge a PR that includes `.github/workflows/pages.yml` and `.github/pages-stub/` (or run **Pages → workflow_dispatch** on `main`).
3. Confirm the GitHub Pages URL meta-refreshes to https://ondelan.com/scan/. The stub is `index.html` plus `404.html`. It is not the Vite `apps/web` build.

**Do not attach a CNAME** (no `CNAME` file, no Pages custom domain). The brochure is `https://ondelan.com/scan/` on the company site. Pointing Pages at a hostname whose DNS is missing makes github.io look down.

`apps/web` remains in the repo and still builds in CI (`npm run build -w @ondelan/scan-web`). Do not publish that artifact.

## 3. Brochure and review URLs

The public landing is https://ondelan.com/scan/. Consulting: https://ondelan.com and hello@ondelan.com. Confirm:

- `npx ondelan-scan` copy
- ondelan.com links (not a Stripe Payment Link)
- Terms and Privacy on the brochure
- `https://` padlock

Optional: add `/scan/` to the ondelan.com sitemap later. Not required for v0.1.

## 4. GitHub

1. The repository is **public** under `Ondelan-consulting/ondelan-scan`.
2. Settings → Branches: protect `main` (PR required, status checks: `lint · typecheck · test · build · secrets · pack`)
3. Topics if missing: `supabase`, `stripe`, `security`, `cli`

## 5. Product copy you should eyeball

- Site and email in `packages/cli/src/cta.ts` and `apps/web/index.html` (`https://ondelan.com`, `hello@ondelan.com`)
- No Stripe Payment Links or fixed consulting prices in those files
- `hello@ondelan.com` / `security@ondelan.com` inboxes exist
- npm description and GitHub About: "Free local scanner for Supabase + Stripe + LLM apps. Scan only what you own."
- GitHub About homepage: `https://ondelan.com/scan/`

## 6. Firebase (later, for Functions)

`firebase.json` still describes Hosting for a future Cloud Functions project. Do **not** deploy Hosting now. When you need callable functions, create the Firebase project then; keep the brochure on ondelan.com.

MCP package `ondelan-scan-mcp` is a second npm name (workspace `packages/mcp`). Catalog submits (MCP Registry, Smithery, Cursor Directory, Docker MCP Catalog, awesome-mcp-servers, Claude Code marketplace) are prepared under `distribution/` and listed in `distribution/README.md`. **Do not submit them from an agent.**

**Trusted Publisher** for `ondelan-scan-mcp` on https://www.npmjs.com/package/ondelan-scan-mcp/access :

- GitHub Organization: `Ondelan-consulting`
- Repository: `ondelan-scan`
- Workflow filename: `release-mcp.yml`
- Environment: leave empty

Then publish with one tag (do not `npm publish` from a laptop once trusted publishing is on):

```bash
git checkout main
git pull
git tag mcp-v0.2.5
git push origin mcp-v0.2.5
```

`.github/workflows/release-mcp.yml` runs `npm publish --workspace=ondelan-scan-mcp --access public --provenance`. The tag `mcp-vX.Y.Z` must match `packages/mcp/package.json` version `X.Y.Z`. **Do not publish from this agent.** Jean publishes.

## 7. What this repo will not do for you

- It does not `npm publish`
- It does not enable GitHub Pages in repo settings
- It does not add a `CNAME` file
- It does not create DNS records
- It does not `firebase deploy`
- It does not create the npm org or 2FA
- It does not submit MCP catalogs, Smithery, Cursor Directory, Docker MCP Catalog, or awesome-mcp-servers

## 8. Smoke after launch

```bash
npx ondelan-scan --help
npx ondelan-scan --list-checks
npx ondelan-scan --path ./packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable
# expect critical USING (true), md/html reports, CTA links, no "secure" verdict
```

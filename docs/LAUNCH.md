# Launch steps (Jean only)

The GitHub repo is **public**. Do not publish the npm package until 2FA is on.

Ondelan Scan v0.1 ships as:

- npm CLI `ondelan-scan` (this repo, `packages/cli`)
- static site at `https://jrking365.github.io/ondelan-scan/` (GitHub Pages, `apps/web`), later `https://scan.ondelan.com/`

CI deploys the landing page when `apps/web/**` or `.github/workflows/pages.yml` lands on `main`. npm publish is still a signed tag, not this agent.

## 0. Accounts you need

- GitHub: `jrking365/ondelan-scan` (public)
- npmjs.com account or org
- DNS for `ondelan.com` (wherever the zone lives today)
- Stripe Payment Links already exist (do not rotate them in copy without updating the repo)
- Google account with Firebase: **later**, only if you add Cloud Functions. Hosting is GitHub Pages now.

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
   - On npmjs.com: enable **2FA**, then **Trusted Publisher** for GitHub Actions: repository `jrking365/ondelan-scan`, workflow file `release.yml`, environment empty unless you add one.
   - Docs: https://docs.npmjs.com/trusted-publishers
   - After that, publish by **signed git tag** (see below), not `npm publish` from a laptop. The workflow runs `npm publish --access public --provenance` with `id-token: write`.
   - First publish still needs you to **claim the name** `ondelan-scan` (create the package once if trusted publishing requires an existing package: `npm publish` from your laptop with 2FA **once**, then switch to tags).

7. **Signed git tags**

   ```bash
   git checkout main
   git pull
   git tag -s v0.1.0 -m "ondelan-scan 0.1.0"
   git push origin v0.1.0
   ```

   Protect tags in GitHub (Settings → Rules) so only you can push `v*`. Actions are pinned by commit SHA (S21 / Trivy-class supply chain).

If `ondelan-scan` is taken, stop and rename (for example `@ondelan/scan`) in `packages/cli/package.json` `name` and the README install line, then publish.

**Do not publish from this agent.** Jean publishes.

## 2. GitHub Pages (landing)

1. Settings → Pages → **Source: GitHub Actions**. Do this before or right after merging the Pages workflow. This agent does not change repo settings.
2. Merge a PR that includes `.github/workflows/pages.yml` (or run **Pages → workflow_dispatch** on `main`).
3. Confirm https://jrking365.github.io/ondelan-scan/ loads Home, Terms (`terms.html`), Privacy (`privacy.html`), and the copy button.

Asset URLs are relative (`base: './'`). The same build works on the github.io project path and later at the root of `scan.ondelan.com`.

**Do not commit a `CNAME` file until DNS for `scan.ondelan.com` exists.** If GitHub Pages sees a custom domain whose DNS is missing, github.io starts redirecting to that host and the site looks down.

## 3. DNS for scan.ondelan.com (after Pages works on github.io)

1. **Jean** adds DNS: `CNAME scan → jrking365.github.io` (the `scan` name under `ondelan.com`).
2. Wait until `dig scan.ondelan.com` shows that CNAME (propagation).
3. **Lead** then sets the custom domain in GitHub: Settings → Pages → Custom domain `scan.ondelan.com` → **Enforce HTTPS**.
4. Only after that, a follow-up can add `apps/web/public/CNAME` with `scan.ondelan.com` so Actions deploys keep the domain. Not in this change.
5. Visit https://scan.ondelan.com and check:
   - `npx ondelan-scan` copy box
   - $149 / $29 / $499 Stripe links
   - Terms and Privacy
   - `https://` padlock

Optional: add `scan.ondelan.com` to the ondelan.com sitemap later. Not required for v0.1.

## 4. GitHub

1. The repository is **public**.
2. Settings → Branches: protect `main` (PR required, status checks: `lint · typecheck · test · build · secrets · pack`)
3. Topics if missing: `supabase`, `stripe`, `security`, `cli`

## 5. Product copy you should eyeball

- Stripe Payment Links in `packages/cli/src/cta.ts` and `apps/web/index.html`
- `hello@ondelan.com` / `security@ondelan.com` inboxes exist
- npm description and GitHub About: "Free local scanner for Supabase + Stripe + LLM apps. Scan only what you own."

## 6. Firebase (later, for Functions)

`firebase.json` still describes Hosting for a future Cloud Functions project. Do **not** deploy Hosting now. When you need callable functions, create the Firebase project then; keep the brochure on GitHub Pages.

## 7. What this repo will not do for you

- It does not `npm publish`
- It does not enable GitHub Pages in repo settings
- It does not add a `CNAME` file
- It does not create DNS records
- It does not `firebase deploy`
- It does not create the npm org or 2FA

## 8. Smoke after launch

```bash
npx ondelan-scan --help
npx ondelan-scan --list-checks
npx ondelan-scan --path ./packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable
# expect critical USING (true), md/html reports, CTA links, no "secure" verdict
```

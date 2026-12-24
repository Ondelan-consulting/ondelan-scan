# Launch steps (Jean only)

The GitHub repo stays **private** until you choose otherwise. Do not change visibility from this checklist. Do not publish until 2FA is on.

Ondelan Scan v0.1 ships as:

- npm CLI `ondelan-scan` (this repo, `packages/cli`)
- static site at `scan.ondelan.com` (Firebase Hosting, `apps/web`)

Nothing here is done by CI. You do each step yourself.

## 0. Accounts you need

- GitHub: `jrking365/ondelan-scan` (already exists, keep private)
- npmjs.com account or org
- Google account with Firebase
- DNS for `ondelan.com` (wherever the zone lives today)
- Stripe Payment Links already exist (do not rotate them in copy without updating the repo)

## 1. npm account / org with 2FA, then publish

1. Create an npm user (or an org `ondelan`) at https://www.npmjs.com/signup
2. Enable **2FA** (account settings → two-factor authentication). Required for publish.
3. If you want the package owned by an org:
   - Create org `ondelan`
   - `npm login`
   - Add the package under that org later with `npm publish --access public` from a package name `@ondelan/scan` only if you rename. **v0.1 uses the unscoped name `ondelan-scan`.** Claim it before someone else does.
4. From a clean checkout of `main` after this PR is merged:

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

## 2. Firebase project and Hosting site

1. https://console.firebase.google.com → Add project (suggested id: `ondelan-scan`)
2. Disable Google Analytics if asked (the brochure collects nothing)
3. Build Hosting:
   - Product: **Hosting** → Get started
   - Create a site named `ondelan-scan` (must match `firebase.json` `"site": "ondelan-scan"`)
4. On your laptop:

   ```bash
   npm i -g firebase-tools
   firebase login
   firebase use --add    # pick the project, alias default
   ```

   This rewrites `.firebaserc`. Commit that file if the project id is not a secret.

5. Build and deploy **from the repo root** (so `firebase.json` `"public": "apps/web/dist"` resolves):

   ```bash
   npm ci
   npm run build -w @ondelan/scan-web
   firebase deploy --only hosting
   ```

   Target: Hosting site `ondelan-scan`, public dir `apps/web/dist`.

6. Confirm the default URL (`https://ondelan-scan.web.app` or `https://ondelan-scan.firebaseapp.com`) loads Home, Terms, Privacy, and the copy button.

## 3. DNS for scan.ondelan.com

1. In Firebase Hosting → the `ondelan-scan` site → **Add custom domain** → `scan.ondelan.com`
2. Firebase will show records. Typical pattern:
   - A records to Firebase IPs, **or**
   - A CNAME from `scan` to `ondelan-scan.web.app` (follow the console; do not invent values)
3. In the `ondelan.com` DNS zone, add exactly those records.
4. Wait for HTTPS provisioning (Firebase issues the cert).
5. Visit https://scan.ondelan.com and check:
   - `npx ondelan-scan` copy box
   - $149 / $29 / $499 Stripe links
   - `/terms` and `/privacy`
   - `https://` padlock

Optional: add `scan.ondelan.com` to the ondelan.com sitemap later. Not required for v0.1.

## 4. GitHub

1. Keep the repository **private** for now.
2. Settings → Branches: protect `main` (PR required, status checks: `lint · typecheck · test · build · secrets · pack`)
3. When you are ready to go public (separate decision):
   - Settings → Change repository visibility → Public
   - Double-check Gitleaks is green and fixtures still contain only `FAKE` keys
   - Add topics: `supabase`, `stripe`, `security`, `cli`

## 5. Product copy you should eyeball

- Stripe Payment Links in `packages/cli/src/cta.ts` and `apps/web/index.html`
- `hello@ondelan.com` / `security@ondelan.com` inboxes exist
- npm description and GitHub About: "Free local scanner for Supabase + Stripe + LLM apps. Scan only what you own."

## 6. What this repo will not do for you

- It does not `npm publish`
- It does not `firebase deploy`
- It does not change GitHub visibility
- It does not create DNS records
- It does not create the npm org or 2FA

## 7. Smoke after launch

```bash
npx ondelan-scan --help
npx ondelan-scan --list-checks
npx ondelan-scan --path ./packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable
# expect critical USING (true), md/html reports, CTA links, no "secure" verdict
```

# Free Public Deployment Guide (Option B)

Deploy Vault publicly for **\$0/month** using:
- **Database**: [Neon](https://neon.tech) (free managed PostgreSQL)
- **Encrypted Blob Storage**: [Cloudflare R2](https://developers.cloudflare.com/r2/) (10 GB free/month, \$0 egress)
- **Coordinator API**: [Render](https://render.com) (free Docker web service)
- **Web UI + Same-Origin Proxy**: [Cloudflare Pages](https://pages.cloudflare.com) (free HTTPS + `*.pages.dev` domain)

> **Why this works with strict security**: `functions/api/[[path]].ts` proxies `/api/*` through your `*.pages.dev` origin straight to Render, keeping `HttpOnly; Secure; SameSite=Strict` cookies and strict CSP (`connect-src 'self'`) working with zero CORS changes.

## Honest Free-Tier Tradeoffs
- **Cloudflare R2** requires a payment card on file to enable, though usage stays \$0 within 10 GB storage / 1M Class A ops / 10M Class B ops per month.
- **Render free tier** spins down after ~15 minutes of inactivity; the first request wakes it up in ~30–50 seconds.
- **S3/R2 mode** stores encrypted chunks under `chunks/<32-hex-id>` only (no user IDs, filenames, or file IDs).

---

## Step 1: Push Your Repo to GitHub
Make sure `main` is pushed to a GitHub repository (private or public). Never commit `.env`.

## Step 2: Create Free Neon PostgreSQL Database
1. Sign up at Neon and create a new project (`vault`).
2. Copy the **pooled** PostgreSQL connection string (`postgres://...sslmode=require`). This is your `DATABASE_URL`.
3. Migrations (`api/migrations/001_init.sql`) run automatically when the API boots.

## Step 3: Create Free Cloudflare R2 Bucket
1. In Cloudflare Dashboard → **R2 Object Storage** → Create bucket `vault-chunks`.
2. Go to **Manage R2 API Tokens** → Create API token with **Object Read & Write** scoped to `vault-chunks`.
3. Save:
   - `S3_ENDPOINT`: `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`
   - `S3_BUCKET`: `vault-chunks`
   - `S3_ACCESS_KEY_ID`
   - `S3_SECRET_ACCESS_KEY`

## Step 4: Generate `PRELOGIN_HMAC_SECRET`
Locally run:
```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

## Step 5: Deploy Coordinator API on Render
1. In Render → **New** → **Blueprint** (or **Web Service** from your GitHub repo using `render.yaml`).
2. Set the secret environment variables:
   - `DATABASE_URL` (from Neon)
   - `PRELOGIN_HMAC_SECRET` (from Step 4)
   - `PUBLIC_ORIGIN` (your Cloudflare Pages URL, e.g. `https://my-vault.pages.dev` — update after Step 6!)
   - `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` (from R2)
3. Deploy and note the Render URL (e.g. `https://vault-api-xxxx.onrender.com`).
4. Verify `https://<render-url>/ready` returns `{"status":"ready","db":"ok",...}`.

## Step 6: Deploy Web UI + Proxy on Cloudflare Pages
1. In Cloudflare Dashboard → **Workers & Pages** → **Create** → **Pages** → Connect to Git.
2. Build settings:
   - **Root directory**: `/` (leave blank — npm workspace needs root `package-lock.json`)
   - **Build command**: `npm run build -w shared && npm run build -w web`
   - **Build output directory**: `web/dist`
3. Add **Environment variable** `API_ORIGIN` = `https://vault-api-xxxx.onrender.com` (no trailing slash). Cloudflare Pages automatically detects `functions/api/[[path]].ts` at the repo root and `web/public/_headers` in the build output.
4. Deploy. You'll get `https://<project>.pages.dev`.
5. Go back to Render and set `PUBLIC_ORIGIN` to `https://<project>.pages.dev` (exact match, no trailing slash) and redeploy.

## Step 7: Verify Live
1. Open `https://<project>.pages.dev`.
2. Register an account, **download** the recovery key `.txt`, upload a file, reload (locks vault), sign back in, download and verify it opens cleanly.
3. Optional: add a custom domain in Cloudflare Pages and update `PUBLIC_ORIGIN` on Render.

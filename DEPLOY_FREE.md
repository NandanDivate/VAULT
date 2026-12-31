# Free Public Deployment Guide (Option B — No R2 Card Needed)

Deploy Vault publicly for **\$0/month** using:
- **Database**: [Neon](https://neon.tech) (free managed PostgreSQL)
- **Encrypted Blob Storage**: **Neon Object Storage** (built into your linked Neon project, S3-compatible, private bucket `vault-chunks`)
- **Coordinator API**: [Render](https://render.com) (free Docker web service)
- **Web UI + Same-Origin Proxy**: [Cloudflare Pages](https://pages.cloudflare.com) (free HTTPS + `*.pages.dev` domain)

> **Why this works with strict security**: `functions/api/[[path]].ts` proxies `/api/*` through your `*.pages.dev` origin straight to Render, keeping `HttpOnly; Secure; SameSite=Strict` cookies and strict CSP (`connect-src 'self'`) working with zero CORS changes.

## Honest Free-Tier Tradeoffs
- **Render free tier** spins down after ~15 minutes of inactivity; the first request wakes it up in ~30–50 seconds.
- **Neon Object Storage** runs in the same region as your Postgres database (`aws-ap-southeast-1` Singapore) and stores encrypted chunks under `chunks/<32-hex-id>` only (no user IDs, filenames, or file IDs).

---

## Step 1: Neon Database & Object Storage (Already Configured!)
Your linked Neon project (`morning-poetry-15510066`) provides both PostgreSQL and the private `vault-chunks` S3 bucket declared in `neon.ts`. All credentials are pulled into your local `.env.local` (gitignored):

- `DATABASE_URL` → use for Render's `DATABASE_URL`
- `AWS_ENDPOINT_URL_S3` → use for Render's `S3_ENDPOINT`
- `AWS_REGION` → use for Render's `S3_REGION`
- `AWS_ACCESS_KEY_ID` → use for Render's `S3_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY` → use for Render's `S3_SECRET_ACCESS_KEY`
- Bucket name → `vault-chunks` (set Render's `S3_BUCKET=vault-chunks`)

Migrations (`api/migrations/001_init.sql`) run automatically when the API boots.

## Step 2: Generate `PRELOGIN_HMAC_SECRET`
Locally run:
```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

## Step 3: Deploy Coordinator API on Render
1. Go to [render.com](https://render.com) → **New** → **Blueprint** (select your `NandanDivate/VAULT` GitHub repo — uses `render.yaml`).
2. Fill in the secret environment variables (copy values locally from `.env.local`, **never** commit them to git):
   - `DATABASE_URL` (from `.env.local`)
   - `PRELOGIN_HMAC_SECRET` (from Step 2)
   - `PUBLIC_ORIGIN` (placeholder `https://localhost` for now — update in Step 5!)
   - `S3_ENDPOINT` (value of `AWS_ENDPOINT_URL_S3` from `.env.local`)
   - `S3_REGION` (value of `AWS_REGION` from `.env.local`)
   - `S3_BUCKET` = `vault-chunks`
   - `S3_ACCESS_KEY_ID` (value of `AWS_ACCESS_KEY_ID` from `.env.local`)
   - `S3_SECRET_ACCESS_KEY` (value of `AWS_SECRET_ACCESS_KEY` from `.env.local`)
3. Choose region **Singapore** (matches your Neon database).
4. Deploy and copy your Render URL (e.g. `https://vault-api-xxxx.onrender.com`).
5. Verify `https://<render-url>/ready` returns `{"status":"ready","db":"ok",...}`.

## Step 4: Deploy Web UI + Same-Origin Proxy on Cloudflare Pages
1. In Cloudflare Dashboard → **Workers & Pages** → **Create** → **Pages** → Connect to your `NandanDivate/VAULT` repo.
2. Build settings:
   - **Root directory**: `/` (leave blank — npm workspace needs root `package-lock.json`)
   - **Build command**: `npm run build -w shared && npm run build -w web`
   - **Build output directory**: `web/dist`
3. Add **Environment variable**:
   - `API_ORIGIN` = `https://vault-api-xxxx.onrender.com` (no trailing slash)
4. Deploy. Cloudflare Pages automatically picks up `functions/api/[[path]].ts` and `web/public/_headers`. Copy your `https://<project>.pages.dev` URL.

## Step 5: Connect `PUBLIC_ORIGIN` on Render
1. Back in Render → your `vault-api` service → **Environment**.
2. Set `PUBLIC_ORIGIN` to your exact Cloudflare Pages URL (e.g. `https://<project>.pages.dev`, no trailing slash).
3. Save & let Render redeploy.

## Step 6: Verify Live
1. Open `https://<project>.pages.dev`.
2. Register an account, **download** the recovery key `.txt`, upload a file, reload (locks vault), sign back in, download and verify it matches!

# secheaders (web version)

A web frontend for checking a website's security HTTP headers, backed by a
small free Cloudflare Worker. Grades HSTS, CSP, cookie flags, and more (same
rules as the [secheaders CLI](../secheaders)).

> **Scope:** only check sites you own or are authorised to test. The Worker
> only reads headers a server already sends back publicly — no exploitation,
> no port scanning.

## Why a Worker is needed

Browsers hide most security headers from JavaScript running on a different
origin (CORS). A real check has to happen server-side. `worker.js` is that
tiny server: it fetches the target URL and returns a small JSON report.
`index.html` is the page you actually visit; it just calls the Worker.

## Deploy (free, ~5 minutes)

1. Go to **dash.cloudflare.com**, sign up free, and go to **Workers & Pages**.
2. **Create** → **Workers** → give it a name, e.g. `secheaders-api` → **Deploy**.
3. Open the new Worker → **Edit code**. Delete the placeholder code, paste in
   the entire contents of `worker.js`, then click **Deploy**.
4. Copy the Worker's URL, shown at the top (e.g.
   `https://secheaders-api.yourname.workers.dev`).
5. Open `index.html` in a text editor, find this line near the top of the
   `<script>`:
   ```js
   var API_BASE = "REPLACE_WITH_YOUR_WORKER_URL";
   ```
   and replace the placeholder with your Worker's URL (keep the quotes, no
   trailing slash).
6. Upload `index.html` to a repo and enable GitHub Pages, same as any other
   static page.

## Security notes

- The Worker blocks requests to `localhost`, private IP ranges
  (`10.x`, `172.16-31.x`, `192.168.x`) and the cloud metadata address
  (`169.254.169.254`) to reduce SSRF abuse, since the endpoint is public.
- It discards the response body and reads only headers.
- CORS is open (`*`) because the output is non-sensitive (just header
  presence/absence), so anyone can call the Worker directly if they want.

## Local testing

`worker.js` exports `analyzeHeaders` and `isPrivateHost` as plain functions
with no network calls, so the scoring and SSRF-guard logic can be unit
tested with any JS test runner without deploying anything.

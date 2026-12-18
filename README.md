# Mandacaru

Mandacaru follows a URL to see where it really goes. It opens the URL in headless Chromium, records every redirect on the way, checks the landing page for redirect and obfuscation tricks, and gives the result a malvertising risk score from 0 to 1, with a screenshot of where the browser ended up.

It has a second mode for site owners, the [site survey](#site-survey): type a domain and Mandacaru loads a handful of its pages as several kinds of visitor and reports where on the site any compromise lives, with the URL and a code snippet.

It is a proof of concept: a FastAPI service, Celery workers running Playwright, PostgreSQL, Redis, and a React dashboard.

## Quick start

```bash
docker compose up --build
```

| Service   | URL                     |
|-----------|-------------------------|
| Dashboard | http://localhost:5173   |
| API       | http://localhost:8000   |
| API docs  | http://localhost:8000/docs |

The stack runs PostgreSQL, Redis, the API (which applies Alembic migrations on start), two scan workers, one site-check worker (`site-worker`) and the dashboard. The database credentials in `docker-compose.yml` are development defaults; change them before exposing the stack anywhere.

The scan workers run Google Chrome stable by default, so the browser gets Chrome's security builds the day Google ships them; rebuild the image on that cadence (weekly is adequate). Google publishes no Linux arm64 Chrome, so on Apple-silicon Docker build with Playwright's bundled Chromium instead:

```bash
BROWSER_CHANNEL=chromium docker compose up --build
```

(or put `BROWSER_CHANNEL=chromium` in a `.env` file next to `docker-compose.yml`). That build is only re-patched when Playwright releases, so prefer an amd64 host for anything beyond development.

The API and worker containers run as a non-root user (uid 1001). If you have an `artifacts_data` volume created by an earlier root-based image, give it to that user once before starting:

```bash
docker run --rm -v mandacaru_artifacts_data:/a alpine chown -R 1001:1001 /a
```

Start a scan from the dashboard, or with curl:

```bash
curl -s -X POST localhost:8000/scan -H 'content-type: application/json' -d '{"url": "http://google.com", "profile": "mobile-ios"}'
```

or check a whole site:

```bash
curl -s -X POST localhost:8000/site-scan -H 'content-type: application/json' -d '{"site": "example.com"}'
```

### Upgrading a stack from before the package rename

Until the package rename, the stack ran as Compose project `pnakotic`: volumes `pnakotic_postgres_data`, `pnakotic_redis_data` and `pnakotic_artifacts_data`, Postgres role `pnakotic_admin` and database `pnakotic_memory`, and Celery tasks `pnakotic.scan` and `pnakotic.site_scan`. `docker-compose.yml` now pins the project name to `mandacaru`. After the rename, `docker compose up` starts on new, empty volumes and leaves the old ones untouched. Changing `POSTGRES_USER` / `POSTGRES_DB` has no effect on a data directory that already exists, so the old volume can't simply be renamed. Move the data over once, in this order. Every old-stack command names the project with `-p pnakotic`, so they work whichever version of the code is checked out.

1. Stop new jobs and let the queues drain. The new workers only know `mandacaru.*` task names and start with an empty Redis volume, so any message still queued under `pnakotic.*` would be dropped. Repeat the count until it is 0:

   ```bash
   docker compose -p pnakotic stop api frontend
   ```

   ```bash
   docker compose -p pnakotic exec db psql -U pnakotic_admin -d pnakotic_memory -c "select count(*) from scan_jobs where status in ('queued', 'running')"
   ```

   If you skip this step, nothing hangs. The API's sweeper marks a job still `queued` as failed after `QUEUED_JOB_TIMEOUT_MINUTES` (60 by default).

2. Dump the database, then take the old stack down. Leave out `-v`, so the old volumes stay as a fallback:

   ```bash
   docker compose -p pnakotic exec -T db pg_dump -U pnakotic_admin -d pnakotic_memory -Fc --no-owner --no-privileges > mandacaru-db.dump
   ```

   ```bash
   docker compose -p pnakotic down
   ```

3. Rename the checkout folder to `mandacaru` (see [Development](#development)) and update to the renamed code. From inside the folder, create the new project's containers and volumes without starting them:

   ```bash
   docker compose up --build --no-start
   ```

4. Copy the artifacts. The new image runs as the same uid (1001), so ownership carries over:

   ```bash
   docker run --rm -v pnakotic_artifacts_data:/from:ro -v mandacaru_artifacts_data:/to alpine cp -a /from/. /to/
   ```

5. Start only the database and restore into it. Do the restore before the API starts: on startup the API runs Alembic and `create_all`, and a restore into existing tables fails.

   ```bash
   docker compose up -d --wait db
   ```

   ```bash
   docker compose exec -T db pg_restore -U mandacaru_admin -d mandacaru_memory --no-owner --no-privileges < mandacaru-db.dump
   ```

6. Start the rest. Once old reports and screenshots open in the dashboard, remove the old volumes and images:

   ```bash
   docker compose up -d
   ```

   ```bash
   docker volume rm pnakotic_postgres_data pnakotic_redis_data pnakotic_artifacts_data
   ```

   ```bash
   docker image rm pnakotic-api pnakotic-worker pnakotic-site-worker pnakotic-frontend
   ```

Redis is not copied: once the queues are drained, it holds only Celery result entries that are no longer needed.

## How a scan works

1. `POST /scan` checks the URL and creates a job in `queued`. It rejects any host that resolves to a private, loopback, link-local or other non-public address.
2. A worker picks the job up, sets it to `running`, and opens the URL in Chromium with the chosen browser profile.
3. Every main-frame redirect is recorded as a hop: HTTP 3xx responses, and client-side navigations the browser reports through CDP (`window.location` assignments as `js_location`, meta refresh as `meta_refresh`, form submissions and anchor clicks as informational `client_navigation`). Redirects on images, scripts and iframes are ignored, and scanning stops after 10 redirects (a likely loop).
4. Popups and new tabs are blocked, but each attempt is recorded as a `popup_open` hop with its destination. Nothing is loaded.
5. The page is loaded with a bounded settle period, then the HTML is checked for redirect code that did not fire (`meta_refresh_code`, `js_location_code`), `atob` / `String.fromCharCode` obfuscation, long base64 payloads and ClickFix lure text ("press Win+R … Ctrl+V") (input capped at 2 MB). A full-page screenshot is saved. A slow subresource that keeps the page from settling no longer skips the analysis or the screenshot.
6. While the page runs, hooks record what it tries to do to the visitor (`page_behavior` hops): clipboard writes (flagged when the text is a shell command, the ClickFix pattern), downloads it starts on its own (cancelled, never kept), alert/confirm/prompt dialogs, fullscreen and keyboard-lock requests, `beforeunload` handlers, `pushState` floods and notification-permission prompts. Events after the click probe (next step) carry `trigger: click`; before it, the page acted on its own. Popups are recorded by the browser itself (`popup_open`, above), not by a page hook.
7. After the landing is captured, the scan clicks once on an empty part of the page (not a link or control) and waits 1.5 s. A popup that opens then is recorded with `trigger: click` (a popunder). If the tab navigates away, that is a `click_hijack` hop. Neither changes the recorded landing.
8. If YARA rules are configured, the rendered HTML, up to 10 subframe documents and the bodies of up to 60 scripts the page loaded are matched against them (`yara_match` hops; see [YARA rules](#yara-rules)). Code the page builds at runtime (`eval`, `new Function`, a script inserted by script) is captured too, up to 20 pieces of 200 000 characters, and matched the same way as a script; with or without rules, each piece is also checked for obfuscator.io markers. With or without rules, scripts loaded from another site are checked for obfuscator.io markers (in the loader and in the loaded body), and a cross-site script whose host answered with Cloudflare's "Suspected Malware" page is recorded; Chromium drops such a response before any event, so that URL is fetched once more through the same egress proxy to read the refusal.
9. Unless the request turns it off, the URL is also loaded in every other browser profile, each in its own context, in parallel. Where each profile landed is compared (see [Scoring](#scoring)).
10. The result is scored and stored, and the job becomes `completed`.

If a worker dies, the job is retried. A background sweeper fails jobs left in `running` for 15 minutes or in `queued` for 60.

### Browser profiles

| Profile          | Emulates |
|------------------|----------|
| `default`        | Desktop Chrome on Linux, 1920×1080 |
| `mobile-ios`     | iPhone Safari, 390×844, touch |
| `mobile-android` | Pixel 8 Chrome, 412×915, touch |
| `search-clicker` | Desktop Chrome arriving from `https://www.google.com/` (what a click on a Google result sends) |
| `facebook-android` | A link tapped in the Facebook app on Android: the in-app WebView, `Referer: https://l.facebook.com/`, `X-Requested-With: com.facebook.katana` |
| `googlebot` | Googlebot Smartphone. Catches cloaking that checks the user agent; a site that verifies Googlebot by reverse DNS still sees a datacenter IP |

Malvertising often fires only for some visitors, so by default every scan loads the URL in all six profiles (`compare_profiles`, on by default). The requested profile's chain is the one shown and stored as the job's hops; the others are summarized in `variants`, with their screenshots under `profiles/<profile>/`. All profiles leave from the same IP, so this catches user-agent, viewport and referrer cloaking, not IP or geo cloaking.

Malvertising often only fires for some visitors, so scanning one URL under several profiles is useful. Chrome user agents carry the real version of the browser doing the scan, and each profile's client hints (`sec-ch-ua*`) match it, so no request names `HeadlessChrome`. The iOS profile sends an empty `sec-ch-ua`, where real Safari sends none. `POST /scan` rejects an unknown profile name with `422`.

### Scoring

**Decisive indicators** settle the verdict alone: the score becomes 1.0 and they lead the findings (and are listed in `decisive`):

- the page wrote a shell command to the clipboard (`powershell`, `mshta`, `cmd /c`, `curl … | sh`, …): ClickFix
- a download of an executable, script, installer, app package or disk image that the page started (on load, or after the click probe on an empty spot)
- two or more browser-lock behaviors together: fullscreen, keyboard lock, `beforeunload` handler, `pushState` flood, 3+ dialogs (the tech-support-scam lock)
- a production YARA rule of severity 4 or 5 matched the page, a frame or a script
- cloaking: profiles landed on different sites and at least one profile's own page scored Suspicious (≥ 0.4) or worse

Everything else adds up, capped at 1.0. With profiles compared, the job's score is the worst profile's score plus the cloaking weight:

| Signal | Weight |
|--------|--------|
| Lands on a raw IP address | 0.5 |
| Observed JS redirect (`location` assignment / `replace()` / `assign()` that fired) to another registrable domain; same-site navigations, including a page reloading itself, are not scored | 0.4 |
| JS obfuscation helpers (`atob`, `String.fromCharCode`), counted once, only together with a cross-site redirect, a brand-name hostname or a credential form | 0.4 |
| Brand name in the hostname that is not the brand's own domain (`zoom` in `us05web-zoom-...pages.dev`), counted once; exempt when the scan lands on the brand's own domain, which makes the hostname the brand's redirector (`googleplay.com` → `play.google.com`) | 0.4 |
| Credential form: a password input on a page that names a brand (title or hostname) it does not belong to | 0.4 |
| Click hijack: the click probe hit no link, yet the page went to another site, counted once | 0.4 |
| Download started by the page, on load or after the click probe (not an executable, e.g. an archive) | 0.4 |
| YARA: exploratory rule of severity 4–5, or production rule of severity 3, once | 0.4 |
| A script the page loads from another site was refused by its CDN as suspected malware (Cloudflare's interstitial in the script's place), once | 0.4 |
| The page's own code (inline, or a file on its own domain) loads a script from another site and either the loader or the loaded script is obfuscator.io-style code, once; a third party's loader (a tag manager) does not count | 0.4 |
| Profiles land on different sites (cloaking), none of them suspicious | 0.35 |
| Popup or new tab to another site (on load or on the click probe), counted once; same-site popups are not scored | 0.3 |
| Suspicious TLD (`.xyz`, `.top`, `.icu`, `.gq`, `.tk`, `.ml`, `.sbs`, `.click`, ... see `scorer.py`) | 0.3 |
| ClickFix lure text (Win+R and Ctrl+V instructions on one page) | 0.3 |
| Observed meta refresh to another registrable domain (a refresh without `url=` is a reload timer and is ignored) | 0.25 |
| More than 5 redirects | 0.2 |
| Redirected to a different registrable domain than the one submitted (unless it is a high-value domain) | 0.2 |
| Lands on a high-value brand domain (Google, X/Twitter, Apple, Microsoft) after a redirect | 0.2 |
| Page title that leads with a brand name (first three words) on a host that is not the brand's, unless a credential form already fired | 0.2 |
| Notification-permission prompt without a click (after the click probe it is reported, not weighted) | 0.2 |
| JS `location` code present in the page but it did not fire, counted once | 0.15 |
| Hosted on a free or disposable platform (`pages.dev`, `workers.dev`, `netlify.app`, `github.io`, ...) | 0.15 |
| Abuse-prone TLD (`.pro`, `.online`, `.shop`, `.site`, `.store`, `.live`, `.fun`, `.work`, `.website`, `.space`) | 0.15 |
| Clipboard write, on load or after the click probe (not a command) | 0.15 |
| Each browser-lock behavior on its own, except a lone `beforeunload` handler (0) | 0.15 |
| YARA: any other match, once | 0.15 |
| Meta refresh tag present in the page but it did not fire, counted once | 0.1 |
| A JavaScript dialog | 0.1 |
| JS obfuscation helpers with no cross-site redirect and no brand signal, counted once (replaces the 0.4 row) | 0.1 |

A result counts as a redirect chain only if at least one real redirect was observed (HTTP 3xx, meta refresh or JS location). Redirect code that did not fire, obfuscation and base64 findings are reported but don't make a chain on their own. Phishing pages usually don't redirect, so the brand, hosting and TLD rules work from the hostname and from the page itself (title, password inputs). Two findings are reported without a weight: navigation to an unreachable host, and a landing document that is not HTML. Brand tokens of six or more letters match inside a hostname label (`googleplay`); shorter ones only as a whole label (`pineapple.com` is not Apple). Base64 inside `data:` URIs is not reported as a payload. The brand, throwaway-hosting and TLD lists are module constants in `src/intelligence/scorer.py`. The weights are hand-tuned heuristics, not a trained model.

## Site survey

Every site survey also checks externally visible WordPress components with WPScan. Detection is
passive by default; select the broader mode in the form (or send `"wordpress_mode": "broad"` to
`POST /site-scan`) to make more requests. The report lists identified components, versions and
known vulnerabilities separately from the compromise verdict. External detection cannot see every
component. Unknown versions, API failures and exhausted quota are shown as incomplete checks;
an HTTP 429 stops further vulnerability requests for that survey. Configure `WPSCAN_API_TOKEN`
in the Compose `.env` before starting the site worker. Each component lookup consumes API quota.
The site worker runs WPScan in an isolated network namespace through the guarded egress proxy.
If WPScan receives a 403 or cannot connect, the survey checks component versions inferred from
same-site script and stylesheet URLs in the HTML already collected. Those versions are hints,
not proof of the installed version, and the report remains incomplete.

The URL probe above follows one URL. The site survey is for an owner who thinks their site has been hacked: they type a domain, wait about a minute, and get a report that says where the compromise is (the page or script URL, and the code around the match). When something is found, the report links to a cleanup service (`CLEANUP_URL`, below). The dashboard's form has a **Site survey** tab (the default) and a **URL probe** tab.

Every page is loaded in a real browser, in a fresh context (no cookies or storage carry over), as several kinds of visitor. Malware that only shows itself to some visitors, or only after its JavaScript runs, is caught by rendering rather than by fetching raw HTML once. The single-URL probe is unchanged.

### How a site survey works

1. `POST /site-scan` normalises the input to `https://<host>[:port]/` (any path, query and fragment are dropped), rejects a non-public host, creates a job of kind `site` in `queued`, and puts it on the `site` queue. One Celery task (`mandacaru.site_scan`) does the whole check with one browser and one egress proxy, under the same SSRF guard as the URL probe.
2. **Homepage.** The homepage is loaded in four profiles at once: `default`, `mobile-ios`, `googlebot` and `search-clicker`. If the `default` load fails with a network-level error (`net::ERR_…`) over https, all four are redone once over http and the report notes "Checked over http".
3. **The site is one host.** It is the host that was entered. If the `default` homepage load is redirected to another host on the same registrable domain (`www.example.com` → `example.com`), that host becomes the site and the report says so. Domains are compared with the public suffix list bundled with `tldextract` (never fetched at run time), so `a.github.io` and `b.github.io` are different sites. If the homepage lands on a different domain instead, that is a Suspicious finding on `/` ("Your homepage sends desktop visitors to …"), and the site stays the entered host.
4. **Pages.** Up to 5 internal pages are picked from the rendered links of the first homepage load that stayed on the site (`default`, then `mobile-ios`, `googlebot`, `search-clicker`). Only links on the site host (or its www/apex twin) that pass the egress check are kept. `wp-admin`, `wp-login.php`, `xmlrpc.php`, `wp-json`, feeds, logout and add-to-cart style URLs, `?replytocom=` and non-page files (images, PDF, archives, media, `.xml`, `.txt`, …) are dropped. One slot goes to each kind the site has, in this order: a post (a `/YYYY/MM/` path, `?p=N`, or the deepest path), a page (`/about/`), an archive (`/category/`, `/tag/`, `/author/`, `/page/2/`) and a contact page; the rest are filled in document order, preferring a first path segment not used yet. A homepage that left the site is never crawled: if no homepage load stayed on the site, only the 404 probe runs and the report says why.
5. **404 probe.** `/mandacaru-<12 random hex>/` is loaded too, since hacks hide in 404 templates. The report shows it as "Your 'page not found' page" (`probe: true` on its page and its blocks).
5a. **Checkout page.** If the homepage looks like a WooCommerce store (the plugin's path, its script variables, a `wc-block-` class or a `woocommerce` class on the page), the store's checkout page is loaded too, since card skimmers live there: the first on-site link ending in `/checkout`, else `/checkout/` at the site root. If it was already one of the picked pages it just keeps its three profiles; otherwise it is loaded as `default` only, before the probe. The report shows it as "Your checkout page" wherever it ends up (a checkout that redirects to the cart still counts). A site that doesn't look like WooCommerce gets no extra load, even with a `/checkout` link.
6. **Other pages.** Each picked page and the probe are loaded as `default`, `mobile-ios` and `googlebot`: up to 23 loads in all with the homepage (22 without a separate checkout load). Screenshots are full-page for the homepage's `default` load and viewport-only for the rest. Each load goes through the same per-load pipeline as a URL probe (redirects, page behaviours, click probe, static analysis, YARA).
7. Each load is scored (site-mode scoring, below), each page's profiles are folded together for cloaking, and the findings are rolled up into the report and a verdict.

### Checkout test run (opt-in)

Tick **Also run a checkout test** in the Site survey form (or send `"checkout": true` to `POST /site-scan`) to have the survey act like a shopper on a WooCommerce store, so a card skimmer that only wakes up at checkout gets something to steal. It is off by default, and a normal survey never adds to a cart, types into a form or clicks Place Order.

- **It runs only on WooCommerce 10.8.0 or later.** The version is read from the homepage's served HTML (the `generator` meta tag, else a core asset's `ver=` or its Jetpack CDN path, `c0.wp.com/p/woocommerce/<version>/`). A lower version, or no readable version, skips the run before the cart is touched. The report then says "Skipped: this check runs on WooCommerce 10.8 or later" or "Skipped: couldn't read the WooCommerce version".
- **What it does:**
  - one desktop visitor, in its own browser, for at most 90 s inside the survey's 150 s;
  - it adds the cheapest in-stock simple product to the cart once and opens the checkout;
  - it tries up to 5 payment methods;
  - it fills fixed fake details (name "Mandacaru Check", `checkout-check@checkout-check.invalid`) and a published test card number (`5555555555554444`, `4000056655665556`, `6011111111111117` or `5200828282828210`, expiry 12/34, CVC 123) into the page's own card fields, never into a payment provider's frame;
  - it clicks Place Order with an order guard armed. Once armed, the guard fails every request from the page, its frames and its workers that isn't GET, HEAD or OPTIONS. That includes the order request: `POST /wc/store/v1/checkout` for the block checkout, `POST /?wc-ajax=checkout` for the classic one. So no order is placed.
  - If the guard can't show that it covers everything, Place Order isn't clicked ("Place Order wasn't clicked: the order guard isn't available").
- **What it reports.** The report gets a **Checkout** section:
  - the steps;
  - the conditions (visitor, payment method, the last four digits of the test card, whether Place Order was clicked);
  - the scripts the checkout loaded, labelled, and what changed since the site's previous checkout run;
  - any of these findings:
    - **The test card number was sent to another website** (Compromised);
    - **…to an unexpected address on your own site** (Suspicious);
    - **Code from outside your site reads the card number** (Suspicious);
    - **Something covers the Place Order button** (Suspicious);
    - card fields that appear once a payment method is chosen, while the payment provider's frame is hidden (Suspicious).
  - With none of those, it says "No card theft was seen under these conditions." It never calls a checkout clean.
- **Limits.** Requests to known payment providers are never counted as theft. The report keeps masked snippets (last four digits), URLs and hashes, never page or script bodies.
- **Testing it.** `tools/woo-testbed/check_checkout_run.py` runs it against the local WooCommerce testbed with each test skimmer and checks that no order was created or changed (`docs/checkout-check-live.md`).

### Time budget

| Limit | Value |
|-------|-------|
| Site budget, from the start of the homepage loads | 150 s |
| Browser contexts at once | 6 |
| Extra time for loads still running at the deadline, then they are cancelled | 10 s |
| Celery soft / hard limit for the task | 240 s / 300 s |
| Per load | the URL probe's caps (30 s navigation, 3 s settle, 1.5 s click settle, 20 s YARA) |

Once the budget is spent no new load starts, and every load that did not run is listed as not checked.

### What a load can be

| State | Meaning |
|-------|---------|
| `checked` | The page loaded (any HTTP status) and its DOM was scanned. A 404 on the probe is the expected result. |
| `partial` | The navigation timed out but a DOM existed and was scanned. Findings count; the report says the page did not finish loading. |
| `not_checked` | Nothing usable was scanned, with a reason: `load_failed` (network error or Chrome's error page), `timeout` (no usable DOM), `budget` (never started, or cancelled) or `challenge` (a bot check). |

A bot-check page is the CDN's, not the site's, so its content is never scanned as if it were the site. A load counts as a challenge when the title is a known challenge title ("Just a moment…", "Attention Required! | Cloudflare"), or the HTML contains `cf-chl`, `cf_chl_opt`, `ddos-guard` or `_Incapsula_Resource`, at any status. `challenge-platform` and `captcha` count only on a 403 or 503 whose HTML is under 20 kB, because Cloudflare adds `challenge-platform` scripts to ordinary pages and plenty of sites mention a captcha. The same small-403/503 rule covers WP Cloud's proof-of-work check (WordPress.com, Pressable): `/__challenge/`, `HASHCASH_CONFIG` or "Checking your browser". Separately, a homepage that answers 401, 403, 407, 418, 429, 451 or any 5xx is not checked ("This site refused our scanner"), whatever the page says: a firewall's block page is not the site.

### What counts as a finding

| Finding | Severity | Where it is shown |
|---------|----------|-------------------|
| YARA match with a production rule of severity 4 or 5 | Compromised | The page URL for the served HTML, the rendered DOM and frames; the script URL (with "loaded by") for a script file |
| Any other YARA match | Suspicious | As above |
| Page behaviour that is decisive in the URL probe: shell command on the clipboard, executable download, two or more browser-lock behaviours | Compromised | The page URL |
| Cloaking that is decisive (profiles landed on different sites and one scores 0.4 or more in site mode) | Compromised | The page URL, with the visitors who were steered |
| Cloaking that is not decisive, when the page's combined score is still 0.4 or more (for example only phones get a 302 to another domain) | Suspicious | The page URL: "Some visitors are sent to a different website", with those visitors and where they land |
| Homepage lands on another domain | Suspicious (Compromised if decisive cloaking) | `/` |
| Obfuscated injector: an inline block or same-site script with obfuscator.io markers that adds a script from another site | Suspicious | The page URL, with the injecting snippet and the loaded URL |
| Obfuscated script from another site, added by an inline block or same-site script that is itself plain (the loaded body carries the obfuscator.io markers) | Suspicious | The page URL, with the loaded URL |
| A script from another site that its CDN refused as suspected malware (Cloudflare's interstitial in the script's place) | Suspicious | The script URL, with "loaded by" naming the page and the code that added it |
| Code the page builds and runs at runtime (`eval`, `new Function`, an inserted inline script) that matches a YARA rule | Compromised or Suspicious, as for any YARA match | The page URL, "Built and run by code on this page while it loaded", naming the code that built it |
| Code the page builds and runs at runtime that carries obfuscator.io markers and matches no rule | Suspicious | The page URL: "Code on this page builds and runs hidden, scrambled code", with the snippet |
| Card payment fields inserted into the page by code from outside the site (another site's script, code built at runtime, inline code that isn't in the HTML the server sent, or a stack the page hid) | Suspicious | The page URL: "Code from outside your site adds card payment fields to this page", with the URLs of the code that added them under Details |
| A page whose own site-mode score is 0.4 or more, with no compromised finding of its own | Suspicious | The page URL, with the scoring lines under Details |

- **Served HTML and rendered DOM.** The HTML the server sent (`served`) is matched as well as the rendered DOM. A match in the served HTML points at the templates or database; a match only in the rendered DOM was added by a script while the page loaded.
- **Snippets.** The window around the first match is up to 240 bytes before and after it, 600 bytes in all, decoded as UTF-8 with replacement and NULs removed, with the match offsets and the 1-based line number. Only the window is stored, never the page or script.
- **Merging.** The same rule with the same snippet on several pages is one finding listing every page, so a footer injection on every page is one block. Each finding says which visitors saw it (all profiles, or for example only Googlebot).
- **Observed script injection.** Script requests started by a script are recorded from the browser's network events (200 per load, 50 injections). A requested script is tied to an inline block only when the initiator's line and column fall inside the block in the served HTML, or the block's text contains the requested URL. A tied YARA finding gains "this code loaded …", and a YARA-matched script gains "loaded by". An injection with no YARA match and no obfuscator markers is never a finding: Tag Manager, Analytics and ad networks do the same on clean sites. The markers are `string_array_rotation` (a function returning a string array plus a `push(shift())` rotation) and `hex_identifier_density` (30 or more `_0x…` identifiers, at least one per 200 characters), over the first 200 000 characters.
- **Card fields.** Card inputs served with the page, or added by the store's own code, a payment provider's or a known vendor's (Hotjar, Klaviyo, ...), are not findings; "What was checked" says "This page has its own card payment fields" under the page. When the scanner couldn't tell whose code added them (the browser didn't give it what it needs to tell the page's own scripts from code added later, such as each script's start position or the HTML the server sent), the page says "We couldn't check who added this page's card fields" instead of raising a finding. Code that reads as the store's is only "no outside code seen": a skimmer built to evade this check can pass as the store's, so the phase-2 checkout check, which follows where typed test-card data goes, is the decisive one.
- **Owner wording.** A YARA finding shows the rule's `description` meta as written; anything else, or a rule without one, gets a generic plain line ("Code matching a known malware pattern", "Some visitors are sent to a different website", …).
- **Off-site landings.** When a load ends on another site, the code matched there belongs to that site: it is shown at the landing URL (or its script URL), marked as being on the website visitors were sent to, with the owner's pages that sent them. That page's injections and scripts are not reported as the site's.
- **Size.** A report holds at most 50 blocks, 20 findings per block, 200 findings in all (compromised ones kept first) and 20 pages per finding; what is left out is counted (`blocks_more`, each block's `findings_more`, `findings_more_total`). When YARA's per-load budget ran out the report notes that some content was too large to check in full.

### Site-mode scoring

The same `MandacaruScorer.score()` is used, with its weights unchanged. When a load lands on the owner's own site (the site host or its www twin), these identity signals are skipped, because they describe an unknown landing site, not a site the owner already runs:

| Skipped for an on-site landing | Why |
|--------------------------------|-----|
| `suspicious_tld`, `watch_tld` | A clean `.xyz` site is not suspect |
| `throwaway_hosting` | A site on `pages.dev` or `github.io` is not suspect |
| `brand_in_hostname`, `brand_in_title` | An owner's own name may contain a brand name |
| `js_obfuscated_only` | Most big bundles use `atob` |
| `ip_landing` | An owner site that was entered as an IP |

A brand-like on-site host also no longer lifts `atob` / `String.fromCharCode` to the 0.4 weight. All of these still apply to an off-site landing, where they describe where visitors were sent, and the URL probe never skips any. The site-mode score is also the one `combine()` uses for "cloaking is decisive when a profile's page scores 0.4 or more".

### Verdicts

| Verdict | When |
|---------|------|
| Compromised | Any finding is compromised, whatever else failed |
| Suspicious | No compromised finding, at least one suspicious one |
| Couldn't check | The homepage's `default` load was not checked (unreachable, bot check, out of time); the report gives the reason. Never Clean |
| Partly checked | No findings, but any homepage load was not checked, or more than half of the other loads were: "No malware found, but N of M checks couldn't run". Never Clean |
| Clean | Otherwise. Loads that were not checked are still listed. With no YARA rules loaded it reads "Clean (no malware rules loaded)" |

For Compromised and Suspicious the report links to `CLEANUP_URL` right under the verdict, with firmer wording for Compromised.

### The report

The report is grouped by where the code lives: finding blocks (one per page URL or script URL, each finding with its snippet, the match highlighted, the line number, how it was found, who saw it, the pages it was on and a collapsed Details), then **External scripts**, then **What was checked**. For a Clean site, What was checked comes first. The report body is plain language, not the dashboard's field-station voice.

- **External scripts.** Every script requested from a host other than the site host, grouped by host, with the pages and profiles that loaded it and whether it is in the page's HTML or added by a script (and by which). Other subdomains of the site's own domain are listed and marked "your domain". It is informational and never changes the verdict. At most 100 hosts and 500 URLs are listed; the rest are counted.
- **What was checked.** Each page with its loads (profile, state, reason, landing, score, screenshot), clean pages folded into "N other pages clean", the number of YARA rule files, how many scripts and frames were scanned, and how many checks could not run.

The report is stored in the result's `metadata_json` (`site`) with no page or script bodies; those are kept apart, in the script store (below). Screenshots are under `pages/<n>/<profile>/landing_*.png`, where `<n>` is the page's index in the report (0 is the homepage).

### Exposure

The site survey is for internal use. It has no rate limit and no per-site cap. The `site-worker` service runs one worker at concurrency 1, so one site survey runs at a time and the rest wait in the `site` queue; the URL probe's workers (`-Q celery`) do not take that queue. Add a rate limit (per IP and per site) and a cap on concurrent checks before exposing it publicly.

## Reading a scan's scripts (JSDecoder)

Every scan keeps the scripts its pages ran, for 30 days, so a researcher can read them through [JSDecoder](https://github.com/fcavallari/jsdecoder):

- **What is kept.** Each load's document, inline scripts, external script bodies and code the page built at runtime (`eval`, `new Function`, inserted scripts), as the scanner's own limits left them, deduplicated by SHA-256 in Postgres. What a load saw but didn't keep is listed with the reason (too large, past a per-page cap, and so on).
- **Analysis.** After a scan, the `analysis-worker` runs JSDecoder's static analysis on every new body. A researcher can also ask for an emulated run of one script, which runs it for 2 s inside JSDecoder's sandbox. JSDecoder runs with no network at all (an empty network namespace on an internal Docker network), a scrubbed environment and time and memory limits.
- **The dashboard.** A scan's **Scripts** tab lists every script, with filters (JSDecoder finding, obfuscation, a recovered host, a scanner finding) and scripts common across many scanned sites folded together. A script's page shows JSDecoder's findings, the hosts it recovered (defanged), the scanner's own findings on it, the decoded layers and the code as plain text, with a raw download. Scanner findings link to the scripts they rest on. **Paste script** takes script text (up to 2 MiB) or one script URL and opens the same page.
- **What it is not.** JSDecoder's output never changes a scan's score, findings or verdict, and its own risk score is not shown: it is there for a researcher to decide, not to decide for them.
- **Retention.** Scans older than 30 days (`RETENTION_DAYS`) are deleted with their results, artifacts and kept scripts. A link to a deleted scan says it expired and offers to run it again.

## API

| Method & path | Description |
|---------------|-------------|
| `POST /scan` | Body `{"url": "https://…", "profile": "default", "compare_profiles": true}`. A URL with no scheme is probed as `https://`. Returns `201` with `task_id`. `400` for a non-public host, `422` for a scheme other than http(s) or an unknown profile, `503` if the queue is unavailable. |
| `POST /site-scan` | Body `{"site": "example.com", "checkout": false}`, a bare host or a URL; `"checkout": true` adds the checkout test run (above). Returns `201` with `task_id`. `400` for a non-public host, `422` for input that is empty, not http(s), has credentials in it or has a bad port, `503` if the queue is unavailable. |
| `GET /tasks?limit=20&before=` | Most recent jobs (newest first, `limit` 1–100), with results where available; `before` (a job's `created_at`) pages back; optional `alert=flagged|compromised` keeps only jobs whose stored alert level matches. Each job has a `kind`: `url`, `site` or `paste`. |
| `GET /tasks/{id}/status` | `queued`, `running`, `completed` or `failed`, plus `error`. `410` with the expired-scan record for a scan the retention purge deleted. |
| `GET /tasks/{id}/results` | Final URL, score, hops, findings and artifact list. `404` until the scan has a result; `410` once it expired. |
| `GET /tasks/{id}/scripts` | The scan's kept scripts with their analysis summaries, the not-kept list and notes. Filters: `finding`, `obfuscation`, `host`, `scanner`, `hide_small_inline`; `sort`. |
| `GET /scripts/{sha}?job={id}` | One script in a scan's context: occurrences, scanner marks, JSDecoder's report and emulations. |
| `GET /scripts/{sha}/raw` | The script's bytes as a plain-text attachment. |
| `POST /scripts/{sha}/emulate`, `POST /scripts/{sha}/analyse` | Ask for an emulated run (`{"referrer": "none" \| "search" \| "page", "job": …}`), or retry a failed analysis. `202`. |
| `POST /paste` | Body `{"text": "…"}` (up to 2 MiB, else `413`) or `{"url": "https://…"}` (`400` for a non-public host). Returns `201` with `task_id`. |
| `GET /tasks/{id}/artifacts/{path}` | A stored artifact, e.g. `screenshots/landing_20261104_101500.png`. |
| `GET /health` | Liveness check. |

`/tasks` and `/tasks/{id}/results` return the same `result` object: `final_url`, `malicious_score`, `is_redirect_chain_detected`, `hops`, `artifacts`, `findings`, `decisive`, `variants` (each profile's landing, redirect count and own score, the requested one first), `cloaking` (landing per profile, or `null`), `yara` (rules loaded and what was scanned, or `null` when YARA is off) and `raw_error`. It also has `kind` (`url` or `site`; results stored before the site survey existed read as `url`). For a `site` job `final_url` is the homepage's `default` landing, `malicious_score` is the worst score of any load, `hops` is empty, and two more fields appear: `site` (the report: `site`, `entered`, `redirected_from`, `verdict`, `blocks`, `blocks_more`, `findings_more_total`, `external_scripts`, `checked`, `blocked_hosts`, `notes`, and `checkout`: the checkout test run, or `null` when it wasn't requested) and `cleanup_url`.

## Configuration

| Variable | Default | Used by |
|----------|---------|---------|
| `DATABASE_URL` | `postgresql+psycopg2://mandacaru_admin:…@db:5432/mandacaru_memory` | API, worker, Alembic |
| `REDIS_URL` | `redis://localhost:6379/0` | API, worker |
| `ARTIFACTS_DIR` | `./artifacts` | API, worker (must be shared between them) |
| `CORS_ORIGINS` | `*` | API (comma-separated list) |
| `STUCK_JOB_TIMEOUT_MINUTES` | `15` | API sweeper |
| `QUEUED_JOB_TIMEOUT_MINUTES` | `60` | API sweeper |
| `SWEEP_INTERVAL_SECONDS` | `60` | API sweeper |
| `RETENTION_DAYS` | `30` | API: scans older than this are deleted with their kept scripts |
| `JSDECODER_DIR` | `/opt/jsdecoder` | Worker, analysis worker: the JSDecoder checkout (its `BUILD` stamp keys each analysis) |
| `JSDECODER_REF` | the pinned commit | Image build arg (`deploy.sh` passes it when set): the JSDecoder commit to install |
| `VITE_API_BASE` | `http://localhost:8000` | Frontend, set at build time (`--build-arg`) |
| `YARA_RULES_DIR` | unset (YARA off) | Worker; `/app/yara-rules` in compose |
| `YARA_RULES_HOST_DIR` | `./yara-rules` | Compose only: the host directory mounted read-only at `/app/yara-rules` |
| `WPSCAN_API_TOKEN` | unset | Site worker: WPScan API token, passed from the Compose `.env` (`WPSCAN_API` is also accepted); a missing or rejected token leaves the WordPress vulnerability check incomplete |
| `CLEANUP_URL` | `https://facheiro.space.fast/` | API: the cleanup link in a Compromised or Suspicious site report. `docker-compose.yml` passes it to the `api` service from your shell or `.env` |

### YARA rules

No rules ship with Mandacaru. Point the worker at a rules directory and it compiles them once per process:

```bash
echo 'YARA_RULES_HOST_DIR=/path/to/your/yara/rules' >> .env
docker compose up -d --build
```

For a rules tree split by target (`html/`, `raw/`, `php/`, …) the worker uses every `html/` rule plus the `raw/` rules whose file name starts with `js`, `html`, `exp_js` or `exp_html` (case ignored; `BROWSER_RAW_PREFIXES` in `yara_scan.py`); PHP rules and other `exp_` / `exploratory_` rules target server files. Any other directory is used whole (`*.yar`, `*.yara`). Each file gets its own namespace and the `filename` external, and a file that fails to compile is skipped and logged. The worker logs `[yara] N rule files from …` at its first scan. Matching uses yara-python (libyara) with a 5 s timeout per buffer, 2 MB per buffer, 12 MB per page and a 20 s budget per page. Rule metadata `severity` (1–5), the `production` / `exploratory` tag, `signatureId` and `description` are read for scoring and display.

## Development

The Python code is imported as the package `mandacaru.src…`, so this folder must be named `mandacaru`. A checkout made before the package rename is still called `pnakotic`; rename it once (`mv pnakotic mandacaru` from the parent folder) and update anything outside the repository that points into it, such as the parent folder's `.claude/launch.json` (`npm --prefix mandacaru/frontend`). Run the API and worker from its **parent** folder:

```bash
pip install -r mandacaru/requirements-dev.txt
```

```bash
playwright install chromium
```

```bash
uvicorn mandacaru.src.api.main:app --reload
```

```bash
celery -A mandacaru.src.workers.celery_app worker -Q celery,site --loglevel=info
```

`-Q celery,site` makes this one worker take both URL probes (the default queue, `celery`) and site surveys (routed to `site`). Without `site` in `-Q`, a site survey stays queued. To mirror Docker instead, run one worker with `-Q celery` and a second with `-Q site --concurrency 1`.

Both need PostgreSQL and Redis. `docker-compose.yml` doesn't publish their ports to the host, so outside Docker use local instances (or add `ports:` to those services), and point `DATABASE_URL` and `REDIS_URL` at `localhost`.

Apply migrations with:

```bash
alembic -c mandacaru/alembic.ini upgrade head
```

The dashboard lives in `frontend/`:

```bash
cd frontend && npm install && npm run dev
```

`npm run build` type-checks with `tsc` and builds into `frontend/dist`.

### Tests

Run from this folder:

```bash
python3 -m pytest
```

Most tests need nothing installed beyond the Python requirements. The API and worker tests use a temporary SQLite database and a fake engine. The site-check logic that needs no browser (identity, page picking, snippets, findings, report) is tested without one. Browser tests use Chromium against a local server and are skipped if Chromium isn't installed. YARA tests write synthetic rules to a temporary folder (no real rules are needed or committed) and are skipped without yara-python. Two of them scan the real `google.com` and need network access.

Run a single test:

```bash
python3 -m pytest tests/test_engine.py::test_redirect_to_internal_host_is_blocked
```

## Project layout

```
src/api/            FastAPI app: endpoints, sweeper, scripts and paste API (scripts.py),
                    retention purge (retention.py)
src/workers/        Celery app: the scan, site-scan, analysis, emulation and paste-fetch tasks
src/analysis/       JSDecoder runner (jsdecoder.py) and single-flight analysis rows (runs.py)
src/scanner/        Playwright engine, browser profiles, static analysis,
                    page-behavior hooks (behavior.py), YARA (yara_scan.py),
                    egress guard (netguard.py), artifact storage;
                    site survey: site_engine.py (orchestrator), site_identity.py,
                    page_picker.py, snippets.py, script_trace.py, obfuscation.py,
                    challenge.py, site_findings.py, site_report.py
src/intelligence/   Scoring
src/database/       SQLAlchemy models and session
alembic/            Migrations
frontend/           React + Vite + Tailwind dashboard
tests/              pytest suite
```

## Security notes

Mandacaru opens untrusted URLs in a real browser, so the scanner limits what that browser can reach:

- Chromium is launched with a per-scan local SOCKS5 proxy (`src/scanner/egress_proxy.py`) as its only route out, and its own DNS is disabled, so every connection it opens (HTTP, WebSocket, workers, iframes, redirect hops) reaches the proxy by hostname. The proxy resolves the name once, allows it only if every resolved address is public, and connects to one of those checked addresses, so a host cannot swap to a private address after the check (DNS rebinding).
- CDP request interception (`EgressGuard`) runs as well, for precise per-URL blocking and `ERR_BLOCKED_BY_CLIENT` errors. Hosts blocked by either layer show up in the scan's findings.
- Popups and service workers are disabled; WebRTC's direct UDP paths are turned off.
- Chromium runs with its sandbox enabled (`chromium_sandbox=True`), and in Docker as a non-root user under the seccomp profile in `seccomp_profile.json`, which allows the user namespaces the sandbox needs.
- Which browser scans run in is chosen by `BROWSER_CHANNEL` (`chrome` in the Docker image, empty for Playwright's bundled Chromium locally). Playwright's bundled Chromium is cut ahead of Chrome's release and only re-patched when Playwright itself releases, so it can lag Chrome stable's security fixes by weeks; the Chrome channel does not. The worker logs the build it is running at its first scan. Branded Chrome also contacts a few Google hosts at startup (accounts, component updates, gstatic); they pass through the egress proxy like any public host. `playwright` is pinned in `requirements.txt` so browser bumps are deliberate.
- Locally, don't scan untrusted URLs on a laptop that holds real credentials unless `BROWSER_CHANNEL=chrome` points at an up-to-date Chrome; the test suite only touches `127.0.0.1` and `google.com`.
- CORS is open (`*`) by default and the API has no authentication. Don't expose it publicly as-is.
- Downloads a page starts are cancelled as soon as they begin; the file is never kept. Everything the page-behavior hooks report is treated as attacker input (known event ids only, strings truncated, at most 100 events), so a page faking events can only raise its own score. The hooks report through a randomly named binding that is removed from `window`, and wrapped functions keep their native `toString()`. A determined page can still detect instrumentation (and headless Chromium in general), so a clean scan is not proof that a URL is benign.
- Kept scripts are live attacker code. They live only in Postgres (never under `ARTIFACTS_DIR`), are served by the API only as plain-text attachments, and the dashboard shows them, and everything JSDecoder recovers from them, as text, under a Content-Security-Policy (`deploy/Caddyfile`). JSDecoder runs in its own `analysis-worker`, on an internal network with no route out, and each run in an empty network namespace.
- YARA rule sets can be private: they are mounted read-only into the worker and never copied into the image or the repository (`yara-rules/` is git- and docker-ignored).

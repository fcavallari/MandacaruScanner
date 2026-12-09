# Investigation tools for checkout-skimmer loaders

`src/investigate/` and `tools/investigate/investigate.py` are tools for one kind of incident: an
obfuscated loader that a WordPress/WooCommerce store serves only on its checkout page. They came
from a field case (2026-12):

- A WPBakery `[vc_raw_js]` element in the Checkout page's `post_content` held
  `base64(rawurlencode(html))`.
- Decoded, that was a fake Google Analytics `(i,s,o,g,r)` snippet. It ran `a.src = atob(r)` on
  `https://trivial-riscv.com/jquery/data.js`, and its GA URL argument was an unused decoy.
- The loader was obfuscator.io output with RC4 strings. It kept `wss://maestrocidr.net/ws` as
  base64 of the reversed string, sent `{"method":"start","host":...}` and got back
  `{"code": ~137 KB}`. It ran that with `new Function` (falling back to a Blob script), then
  removed its own tag.
- The injector was only on `/checkout/` with an item in the cart; an empty cart redirected to
  `/cart/`. The cart page's prefetch of the checkout left DevTools and the HAR without the
  checkout document's body.

They are investigation tools, not part of the survey. Nothing in the API, the workers or the
dashboard calls them.

## What the scanner can reach

The scanner reaches a target over HTTP and through headless Chromium (CDP) behind its per-scan
SOCKS5 egress proxy. It has **no database, WP-CLI or filesystem access** to a live site.

So tools 1, 2 and 6 work over exports: a copy of the site's files, and a `mysqldump` or
`wp db export` SQL file. Tools 3 and 4 work against the live site. A live database query,
WP-CLI, and reading the server's files in place are not implemented. Every report notes this.

## The tools

| Tool | Command | Module | Input |
|------|---------|--------|-------|
| 1. Encoding-aware indicator search | `search` | `indicators.py` | files and/or SQL export |
| 2. Stored-content decoder and script extractor | `stored` | `stored.py`, `layers.py`, `scripts.py` | SQL export |
| 3. Rendered fetch with a real cart | `fetch` | `rendered.py`, `cartflow.py` | live site |
| 4. Dynamic capture under CDP | `capture` | `dynamic.py`, `cartflow.py` | live site |
| 5. Heuristics | (used by 2, 3, 4) | `heuristics.py` | code |
| 6. Attribution | (part of `stored`) | `stored.py` | SQL export |

```bash
python3 tools/investigate/investigate.py search  --out OUT --indicator trivial-riscv.com --indicator maestrocidr.net --files SITE_COPY --dump site.sql
python3 tools/investigate/investigate.py stored  --out OUT --dump site.sql
python3 tools/investigate/investigate.py fetch   --out OUT --site https://store.example/ --variant desktop-chrome --variant iphone-safari --clean-session
python3 tools/investigate/investigate.py capture --out OUT --site https://store.example/
```

Each command writes `OUT/report.json`, `OUT/summary.txt` and `OUT/evidence/`. It exits 1 when a
finding is medium or high, and 0 otherwise.

### 1. Indicator search (`indicators.py`)

Each indicator (at least 4 characters) is searched in these forms:

- plain and reversed;
- base64 at all three byte alignments, also as base64url;
- base64 of the reversed string, and base64 of the URL-encoded string;
- URL-encoded (reserved characters only, and every byte);
- `\x` and `\u` escapes, HTML entities, and `String.fromCharCode` lists (decimal or hex).

Each form is tried as given and lower-cased.

It searches the raw text and every decoded layer (`layers.decode_layers`). A match inside an
encoded layer is reported once, at the shallowest layer that holds it.

Each finding gives:

- the location: a file with line and column, or a database table, column and row key, with the
  line and column in the stored value and in the decoded layer;
- the encoding;
- the decoding steps, and the decoded context around the match.

A match found only in a hidden form is high severity; a plain match is medium.

### 2. Stored content (`stored.py`)

It reads every row of an export and recognises tables by their suffix and columns, so any table
prefix works:

- `posts`, at every status, revisions included;
- `postmeta`, `options`, `users`, `usermeta` and Wordfence's login table;
- any other table, such as a snippets plugin's, which it searches in every string column.

Decoding (`layers.py`) is recursive, at most 4 levels deep and 200 layers, and only on text,
never by running it. It handles:

- WPBakery `[vc_raw_js]` / `[vc_raw_html]`;
- Divi `et_pb_code`;
- JSON (Elementor's `_elementor_data`);
- base64 runs that decode to printable UTF-8;
- percent-encoding;
- `\x` and `\u` escapes and `fromCharCode` lists;
- HTML entities;
- reversed literals.

From each layer it extracts the inline scripts, external `src`, inline `on*` handlers and
`javascript:` URLs, each with its line and column. Bare JavaScript in a layer counts as a
script too.

Each script is scored by tool 5. The checkout, cart and my-account pages (from the
`woocommerce_*_page_id` options) come first. Revisions holding the same script (same normalised
fingerprint) are folded into one finding, with `also_in_rows`.

### 3. Rendered fetch (`rendered.py`)

It runs through the browser context's request client, so it shares the cookies and goes through
the egress proxy. Steps:

1. It sends browser navigation headers: `Accept`, `Sec-Fetch-*`, client hints and `Referer`.
2. It picks the cheapest product from the Store API and adds it to the cart **once**, with the
   classic add-to-cart URL. Add-to-cart is never followed through a redirect.
3. It fetches the cart page, then the checkout page.

For each page it saves the raw response and its headers with SHA-256. It lists the scripts with
line and column, runs the heuristics, and marks what the checkout has that the cart doesn't
(`checkout_only`).

Visitor variants (`--variant`) repeat the flow with another user agent. `--clean-session` also
loads the checkout with no cart, which should redirect. `selective_serving` names the variants
whose checkout differed.

### 4. Dynamic capture (`dynamic.py`)

It opens the cart and checkout pages, each in a new tab with the cache disabled and service
workers bypassed. The cart's prefetch therefore can't serve the checkout document. `CdpRecorder`
records:

- each request's initiator and stack, with async parents up to 32 deep. `after_load` marks
  requests made from the window's load event on; the line is the load event's start, read from
  the navigation timing in an isolated world;
- the bodies of documents and scripts, read with `Network.getResponseBody` and saved with
  SHA-256;
- WebSockets, their handshakes and every frame;
- code built at runtime: `eval` and `new Function`, Blob and `data:` scripts, and scripts
  inserted after load, each with the stack that built it and its source saved.

A frame whose payload contains code that later ran is linked to that runtime script.
`build_report` then gives each endpoint a chain:

`document (line, column) → loader script → WebSocket → executed code`

It never types into the checkout form and never submits it. The order routes
(`?wc-ajax=checkout`, `/wc/store/v1/checkout`, also as `rest_route=`) are aborted with
`ctx.route`, so an order can't be placed even if page code tries. The egress proxy enforces the host policy: public hosts only, or loopback only with
`--loopback-only`.

### 5. Heuristics (`heuristics.py`)

Each reason carries an `id`, a weight and a plain reason string. The score is the sum of the
weights: high at 7 or more, medium at 4, low at 2, info below that.

They cover:

- a script URL or socket URL built with `atob`, `fromCharCode` or a reversed string;
- encoded URL literals;
- an analytics wrapper whose vendor URL is never used, or whose body was altered;
- obfuscator.io's string array, hex identifiers, RC4 decoder and self-defending code;
- self-removal through `document.currentScript`, directly or through a variable;
- `new Function`, Blob scripts, and a WebSocket used as a code loader;
- an off-allowlist host on the checkout, cart or my-account page;
- WebSocket frames that carry JavaScript or whose code ran;
- `no-store` with a wildcard CORS header on a cross-origin script.

The genuine Google Analytics, GTM and gtag snippets score 0. The allowlist
(`DEFAULT_ALLOWLIST`: payment providers, known vendors, analytics, WordPress and CDNs) can be
extended with `--allow`.

### 6. Attribution (part of `stored`)

| Location | Attribution |
|----------|-------------|
| Post | Post ID, type, status, `post_modified`, author; the revision history in date order, each marked for whether it holds the script; the first revision with it and that revision's author |
| Author | Login, email, registration date, roles (from capabilities) and last login (session tokens, common last-login keys, Wordfence) |
| Option | `option_name` and `autoload` |
| Postmeta | `meta_id`, `meta_key` and the post |

## Output

`report.json` has `meta`, `notes` and `findings`, ordered by severity, then priority, then score.
Each finding has:

- `severity`, `score` and `tool`;
- `location`;
- `heuristics` (reasons);
- `encoded` (the stored or served value, clipped), `steps`, `decoded`;
- `decoded_urls` and `hosts`;
- `evidence`: path, SHA-256 and bytes;
- for tool 2, `attribution`;
- for tool 4, `chain`.

`summary.txt` is the same in plain text.

Evidence files are named `<label>.<sha256[:12]>.txt` and are never `.html` or `.js`, so opening
one can't run it.

## Safety

- All fetched and stored content is treated as hostile data. Decoding is string work. Nothing is
  `eval`ed in the scanner, and pages run only in the sandboxed browser behind the egress proxy.
- Read-only on the target. The only state change is one add-to-cart. Requests to the site are
  paced (`--rate-limit`, 1 s by default).
- Indicators are kept as found: the repo has no defanging convention. The static test fixtures
  hold the real case strings, and the browser tests use localhost only.

## Tests

`tests/test_investigate_static.py` is pure and needs no browser. It covers:

- every encoding form and the three base64 alignments;
- tool 1 on the case's `post_content` (`trivial-riscv.com`) and on its loader (`maestrocidr.net`);
- tools 2 and 6 on the case as a SQL export;
- Elementor, Divi, options, handlers and `javascript:` URLs;
- the SQL parser and the report files;
- the CLI.

`tests/test_investigate_live.py` runs a local store on `127.0.0.1` with:

- a checkout that redirects to the cart while the cart is empty;
- a cart that prefetches the checkout;
- a loader served `no-store` with a wildcard CORS header;
- a WebSocket that returns code.

It checks:

- tool 3: line 7, column 9 and the decoded URL of a one-line checkout snippet;
- tool 3 with a real cart, and the checkout-only diff;
- tool 4: the document body read despite the prefetch, the loader marked `after_load`, and the
  full chain document → loader → socket → executed code, with its reasons.

The fixtures (`tests/investigate_fixtures.py`) are built from the case. They include the genuine
GA, GTM and gtag snippets, which must not be flagged.

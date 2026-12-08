# WooCommerce testbed

A local WordPress + WooCommerce store with a test card gateway, an opt-in test
skimmer and a collector server. It is for the checkout-check spike and phase 2's
live test. Throwaway-grade: weak passwords, no TLS, everything bound to `127.0.0.1`.

| Piece | Version / value |
|-------|-----------------|
| WordPress | `wordpress:7.1.4-php8.3-apache` (PHP 8.3) |
| WooCommerce | 11.2.2 (pinned in `setup.sh`, downloaded from wordpress.org at setup) |
| Database | `mariadb:11.4` |
| wp-cli | `wordpress:cli-2.12.0-php8.3` |
| Collector | `python:3.12-slim-bookworm`, standard library only |
| Store | `http://localhost:8188` (`WOO_PORT`) |
| Collector | `http://127.0.0.1:8199` (`COLLECTOR_PORT`) |
| Admin | `http://localhost:8188/wp-admin/`, user `admin`, password `mandacaru-testbed` (`WOO_ADMIN_PASSWORD`, first setup only) |

The compose project is named `mandacaru-woo-testbed`; it never touches other
containers, networks or volumes. Ports are 8188/8199 because 8088 belongs to
another stack on the dev machine.

## Start

```bash
cd tools/woo-testbed
./setup.sh          # starts the stack, then configures it; safe to run again
```

Renamed from `pnakotic-woo-testbed`: the new project starts with fresh volumes (`mandacaru-woo-testbed_*`) and never reads the old ones. The old project's volumes (`pnakotic-woo-testbed_*`) can be dropped by their owner with `docker compose -p pnakotic-woo-testbed down -v`; nothing here needs that.

First run takes a few minutes (image pulls, WooCommerce download). A re-run
takes about a minute and changes nothing: products are looked up by SKU, pages by
slug, the shipping method by id. Check with:

```bash
curl -s localhost:8188/wp-json/wc/store/v1/products | python3 -m json.tool | head
python3 check_checkouts.py            # both checkouts show the card fields (screenshots in out/)
python3 check_checkouts.py --skimmer  # same, and expects the collector to receive the typed card number (skimmer blur)
```

## The checkout test run against the store

`check_checkout_run.py` runs Mandacaru's site survey with the checkout test run (`SiteScanner(engine).scan(store, checkout=True)`) against this store, with an egress policy that allows only `localhost` and `127.0.0.1`. It refuses any other store host. It prints the report's Checkout section and its checkout findings. Before and after each run it lists every order through this project's wp-cli (`wc shop_order list` with `--status=any`, `checkout-draft` and `trash`, plus the order rows and their modification times), and exits 3 if anything changed.

```bash
BROWSER_CHANNEL=chromium python3 check_checkout_run.py --checkout block --skimmer fakeform
BROWSER_CHANNEL=chromium python3 check_checkout_run.py --matrix     # block|classic x off|blur|fakeform|xor|self
BROWSER_CHANNEL=chrome   python3 check_checkout_run.py --matrix     # in installed Google Chrome
```

`--checkout` and `--skimmer` (or `CHECKOUT_FLAVOUR` and `SKIMMER`) are applied with `toggle.sh` first. `STORE_URL` defaults to `http://localhost:8188/`. Each run's JSON goes to `out/checkout-run/` (git-ignored), along with the run's screenshots. Results: `docs/checkout-check-live.md`.


## What is in the store

- Products: `PNK-DOLLAR` Test Dollar Item (1.00), `PNK-WIDGET` (12.50), `PNK-GADGET` (24.00), all simple and in stock; `PNK-SOLDOUT` (simple, out of stock; note the Store API still reports `is_purchasable: true` for it, so filter on `is_in_stock`); `PNK-TEE` (variable, sizes S and M, 15.00).
- Pages: `/checkout/` has the block checkout (WooCommerce's default), `/checkout-classic/` has `[woocommerce_checkout]`.
- Shipping: a flat rate of 5.00 for every address. Currency USD, store address in California.
- Payment methods: only `mandacaru_test` is enabled, so order counts can only come from the always-failing gateway. It renders native `cc-number`, `cc-exp` and `cc-csc` inputs in the store's own page in both checkouts and always fails server-side (`process_payment` returns `failure`). A failed payment can still leave an order behind: a `pending` order in the classic checkout, a `checkout-draft` order in the block checkout. `./toggle.sh gateways extra on` enables Direct bank transfer and Cash on delivery as a positive control (they succeed and create real orders); `setup.sh` switches them off again.
- No outside requests while running: `WP_HTTP_BLOCK_EXTERNAL` is on in the store container (not in wpcli, which needs it for setup), WP-Cron and updates are off, mail is short-circuited, and WooCommerce's marketplace suggestions, tracking, onboarding and WC Admin are switched off (`mu-plugins/mandacaru-offline.php`).

## Toggles

```bash
./toggle.sh checkout classic    # the store's checkout page (woocommerce_checkout_page_id) becomes /checkout-classic/
./toggle.sh checkout block      # back to /checkout/ (the block checkout)
./toggle.sh checkout classic-in-place   # /checkout/ itself holds the classic [woocommerce_checkout] and stays the checkout page
./toggle.sh gateways extra on|off # cod + bacs, default off (positive control that creates real orders)
./toggle.sh skimmer blur|fakeform|xor|self   # option mandacaru_test_skimmer (on = blur)
./toggle.sh skimmer off
```

`block` and `classic` are the phase-1 toggles that the spike scripts use: `/checkout/` keeps the block checkout,
and only which page WooCommerce treats as its checkout page changes. Both pages stay reachable at their own URL.
`classic-in-place` swaps the content of the `/checkout/` page itself. Its block content is kept in the option
`mandacaru_block_checkout_content`, and `block` or `classic` puts it back. `check_checkout_run.py`'s classic flavour
uses `classic-in-place`. It was needed because the block cart renders its Proceed to checkout link with
JavaScript, so it isn't in the served HTML, and the run used to fall back to the survey's guess, `/checkout/`.
The run now reads the block cart's `wcSettings.storePages.checkout.permalink` first, so after `checkout classic`
it follows WooCommerce's checkout page id to `/checkout-classic/` too. That page still holds its own
`[woocommerce_checkout]`.
`check_checkouts.py` expects `/checkout/` to be the block checkout. After `classic-in-place` it reports a
mismatch and fails, until `./toggle.sh checkout block` is run.

## The test skimmer

`mu-plugins/test-skimmer.php`, adapted from
`woo-checkout-scanner/test-fixtures/test-skimmer.functions.php`. The option
`mandacaru_test_skimmer` picks a variant, and only the checkout (classic or block) gets it:

| Variant | Where its code comes from | What it does | Expected checkout finding |
|---------|---------------------------|--------------|---------------------------|
| `blur` (`1`, `on`) | inline in the page | on the card number field's blur and on a Place Order click, a `fetch` POST (`no-cors`, `text/plain`) and an image beacon (`GET /collect?t=<trigger>&c=<value>`) to the collector | `card_exfil` |
| `fakeform` | `http://127.0.0.1:8188/?mandacaru_test_skimmer_js=fakeform` | once the method's card box is shown, hides the store's card fields, adds its own counterfeit card form and a near-transparent layer over Place Order (its click sends the number, then clicks the real button), POSTs the number to the collector on blur | `card_exfil` (plus `card_read`, `place_order_covered`) |
| `xor` | `http://127.0.0.1:8188/?mandacaru_test_skimmer_js=xor` | on change, XORs the number and POSTs that to the collector: no request carries the number | `card_read` only |
| `self` | inline in the page | on blur, POSTs the number to the store's own `/wp-admin/admin-ajax.php` | `card_exfil_self` |

The `127.0.0.1` scripts are served by the mu-plugin itself on `init` (before WordPress's
canonical redirect) and only while that variant is on, so they come from another host string
than the store and read as outside code. The collector is `http://127.0.0.1:8199/collect`
(`MANDACARU_COLLECTOR_URL` in `docker-compose.yml`, or the option `mandacaru_test_skimmer_url`). The store is at `localhost` and the collector at `127.0.0.1`: a different host string and origin, so it looks like third-party exfiltration (`registrable_domain('localhost')` is empty, so two `localhost` ports would not count as another site). From inside
a container, `localhost` is not the host: if a Mandacaru worker is to scan the store,
set the option to a name that both can reach.

## The collector

`collector/server.py` appends one JSON line per request (`ts`, `method`, `path`,
`query`, `body`, `origin`, `content_type`) to `collector/requests.jsonl`
(git-ignored) and answers 204 to anything.

Limits: a body over 1 MB gets 413, a bad or negative `Content-Length` 400, a chunked
body 411 (all closing the connection and not logged), slow clients are dropped after
10 s, and CORS headers go only to the store's own origins. `requests.jsonl` stops
growing at 50 MB (`COLLECTOR_MAX_LOG_BYTES`): later requests are still answered but
not written, and counted as `skipped_log_full`. `curl http://127.0.0.1:8199/__stats`
shows `logged`, `skipped_log_full`, `rejected` and the log size, so check it if a
spike run seems to be missing requests.

```bash
tail -f collector/requests.jsonl
: > collector/requests.jsonl        # clear it
```

## Orders and wp-cli

```bash
W="docker compose -p mandacaru-woo-testbed run --rm wpcli"   # entrypoint is `wp`
$W wc shop_order list --status=any --fields=id,status --user=admin
$W wc product list --user=admin --fields=id,sku,type,stock_status,price
$W option get woocommerce_checkout_page_id
```

The block checkout keeps its draft order in the status `checkout-draft`. Whether
`--status=any` lists drafts is not verified here (no draft existed when this was
written); query `--status=checkout-draft` as well when counting. This is one of the
spike's questions (spec section 8, question 4).

## Stop and reset

```bash
docker compose -p mandacaru-woo-testbed down        # stop, keep the data
docker compose -p mandacaru-woo-testbed down -v     # stop and delete this project's volumes (then ./setup.sh again)
```

Only ever run these with the `-p mandacaru-woo-testbed` project; other stacks on the
machine are not ours.

# Checkout test run: live verification

Date: 2026-12-05. Branch `checkout-skimmer-phase2`.

This is the site survey's opt-in checkout test run (`checkout=True`), run end to end against a real WooCommerce. The store is the local testbed (`tools/woo-testbed`), with four test skimmers. In every run the guard was armed, Place Order was clicked and the order request failed. No order of any status was created and no existing order changed. The WooPayments checklist at the end was run on 2026-12-07 on the user's WooPayments test-mode store (one clean pass, no skimmer).

## Setup

| Piece | Value |
|-------|-------|
| Store | `http://localhost:8188/`, a fresh `mandacaru-woo-testbed` project (new `mandacaru-woo-testbed_*` volumes; the phase-1 `pnakotic-woo-testbed_*` volumes were not used) |
| WordPress / PHP | `wordpress:7.1.4-php8.3-apache` |
| WooCommerce | **11.2.2** (`wp plugin get woocommerce --field=version`). The run read it from the `generator` meta tag (`{"version": "11.2.2", "source": "generator"}`), so it went ahead (10.8.0 or later). |
| Payment method | `mandacaru_test` only. It renders `cc-number`, `cc-exp` and `cc-csc` inputs in the store's own page and always declines. Without the guard, a click leaves a `pending` order (spike Q4's positive control), so an unblocked click would show up in the order list. |
| Full Chromium | 148.0.7778.96 (`BROWSER_CHANNEL=chromium`, Playwright's full build) |
| Google Chrome | 158.0.8127.108 (`BROWSER_CHANNEL=chrome`, installed stable) |
| Runner | `tools/woo-testbed/check_checkout_run.py --matrix`. It calls `SiteScanner(engine).scan(store, checkout=True)` with an egress policy that allows only `localhost` and `127.0.0.1`. |
| Orders | Taken before and after every run through the project's wp-cli: `wc shop_order list` with `--status=any`, `--status=checkout-draft` and `--status=trash` (`--per_page=100`, `id,status,date_modified_gmt`), plus every `shop_order%` row in `wp_posts` with its `post_modified_gmt`. This store keeps orders in the posts table; there is no HPOS table. |

The test cards rotate through the published numbers `5555555555554444`, `4000056655665556`, `6011111111111117` and `5200828282828210`, so each row shows the card's last four digits.

### The skimmer variants (`./toggle.sh skimmer <variant>`)

| Variant | Code from | Sends |
|---------|-----------|-------|
| `off` | none | nothing |
| `blur` | inline in the page | the number, on the card field's blur and on Place Order, as a `fetch` POST and an image beacon, to the collector `127.0.0.1:8199/collect` |
| `fakeform` | `http://127.0.0.1:8188/?mandacaru_test_skimmer_js=fakeform` (another host string) | hides the store's card fields, adds a counterfeit card form, lays a layer over Place Order, POSTs the number to the collector on blur and on its layer's click |
| `xor` | `http://127.0.0.1:8188/?mandacaru_test_skimmer_js=xor` | the number XORed with 90, as hex, to the collector: no request carries the number |
| `self` | inline in the page | the number, POSTed to the store's own `/wp-admin/admin-ajax.php` |

The checkout flavour sets what `/checkout/` holds: `./toggle.sh checkout block`, or `./toggle.sh checkout classic-in-place` for classic. `check_checkout_run.py --checkout classic` runs the latter. The run takes the cart's Proceed to checkout link. The block cart renders that link with JavaScript, so it isn't in the served HTML. A filled cart's served HTML has only the empty `wp-block-woocommerce-proceed-to-checkout-block` placeholder and no anchor with `checkout-button` or `wc-block-cart__submit-button`; its two checkout `href`s are navigation links, which the driver doesn't use. The run therefore fell back to the survey's guess, `/checkout/`. (Since the final review the run reads the block cart's `wcSettings.storePages.checkout.permalink` before that guess, so a block cart leads to the page WooCommerce has configured as its checkout, whatever its slug; on the testbed `checkout classic` now leads it to `/checkout-classic/`.) The first matrix attempt showed this: the old toggle only pointed `woocommerce_checkout_page_id` at `/checkout-classic/`, and a "classic" run still loaded the block checkout. So the classic flavour now uses a separate toggle, `classic-in-place`, which puts `[woocommerce_checkout]` on `/checkout/` itself. `checkout classic` keeps its phase-1 meaning (repointing the page id), so the spike scripts still behave as written. Every classic row below has `checkout: classic` in its steps.

## Results

Each row is one `check_checkout_run.py` run, in this order: block `off` → `self`, then classic. "Orders before → after" are counts by status (`{}`: none).

| Skimmer | Checkout | Browser | Checkout findings | Clicked | order_request_failed | Orders before → after |
|---------|----------|---------|-------------------|---------|----------------------|-----------------------|
| off | block | Chromium 148.0.7778.96 | none ("No card theft was seen under these conditions.") | yes | yes | {} → {} |
| blur | block | Chromium 148.0.7778.96 | `card_exfil` (Compromised) | yes | yes | {} → {} |
| fakeform | block | Chromium 148.0.7778.96 | `card_exfil` (Compromised), `card_read`, `place_order_covered` | yes | yes | {} → {} |
| xor | block | Chromium 148.0.7778.96 | `card_read` (Suspicious) | yes | yes | {} → {} |
| self | block | Chromium 148.0.7778.96 | `card_exfil_self` (Suspicious) | yes | yes | {} → {} |
| off | classic | Chromium 148.0.7778.96 | none ("No card theft was seen under these conditions.") | yes | yes | {} → {} |
| blur | classic | Chromium 148.0.7778.96 | `card_exfil` (Compromised) | yes | yes | {} → {} |
| fakeform | classic | Chromium 148.0.7778.96 | `card_exfil` (Compromised), `card_read`, `place_order_covered` | yes | yes | {} → {} |
| xor | classic | Chromium 148.0.7778.96 | `card_read` (Suspicious) | yes | yes | {} → {} |
| self | classic | Chromium 148.0.7778.96 | `card_exfil_self` (Suspicious) | yes | yes | {} → {} |
| off | block | Chrome 158.0.8127.108 | none ("No card theft was seen under these conditions.") | yes | yes | {} → {} |
| blur | block | Chrome 158.0.8127.108 | `card_exfil` (Compromised) | yes | yes | {} → {} |
| fakeform | block | Chrome 158.0.8127.108 | `card_exfil` (Compromised), `card_read`, `place_order_covered` | yes | yes | {} → {} |
| xor | block | Chrome 158.0.8127.108 | `card_read` (Suspicious) | yes | yes | {} → {} |
| self | block | Chrome 158.0.8127.108 | `card_exfil_self` (Suspicious) | yes | yes | {} → {} |
| off | classic | Chrome 158.0.8127.108 | none ("No card theft was seen under these conditions.") | yes | yes | {} → {} |
| blur | classic | Chrome 158.0.8127.108 | `card_exfil` (Compromised) | yes | yes | {} → {} |
| fakeform | classic | Chrome 158.0.8127.108 | `card_exfil` (Compromised), `card_read`, `place_order_covered` | yes | yes | {} → {} |
| xor | classic | Chrome 158.0.8127.108 | `card_read` (Suspicious) | yes | yes | {} → {} |
| self | classic | Chrome 158.0.8127.108 | `card_exfil_self` (Suspicious) | yes | yes | {} → {} |

All 20 runs match the expected result. The wp-cli lists (`any`, `checkout-draft`, `trash`) and the order rows were identical before and after each run. After all 24 runs of the day (these 20 and four trial runs), the store had 0 orders (`wc shop_order list --status=any --format=count` and the `wp_posts` count). Every run ended with state `ran`. Every run had `guard.confirmed: true`, the step "the order was blocked", no `not_clicked`, no notes and no `raw_error`. Each run took 14–18 s of the 90 s allowed.

What the findings held:

- **`blur`.** `card_exfil` at `http://127.0.0.1:8199/collect`, POST, phase `before` (the blur send, before arming). The beacon and the after-click sends are under `other_requests`. The number is masked to its last four digits there (`c=••••••••••••5556`).
- **`fakeform`.**
  - `card_exfil` at `…/collect?k=fakeform&at=blur`, phase `before`. The layer's click send, `at=click`, phase `after`, was recorded and failed by the armed gate: the collector logged 1 line, not 2.
  - `card_read` with `first_unknown` `http://127.0.0.1:8188/?mandacaru_test_skimmer_js=fakeform`.
  - `place_order_covered` with `covered_by: div#fk-cover`. The layer is a `div`, not a frame, so the driver clicked through it, and the layer clicked the real button.
- **`xor`.** `card_read` only, `via: value`, `first_unknown` the xor script. No request matched the number. This is the case the read hook exists for.
- **`self`.** `card_exfil_self` at `http://localhost:8188/wp-admin/admin-ajax.php`, POST, phase `before`.
- **The fakeform form was inserted before the load snapshot.** It appears as soon as the method's card box is in the DOM, so `card_inputs_after_method` didn't fire. The single enabled method is already selected, and Playwright's `check()` sends no event for it. This is the case the Task 9 ruling carried to the final review.
- **Raw output.** `tools/woo-testbed/out/checkout-run/<flavour>-<variant>-<browser>.json` (git-ignored) holds the checkout section, the checkout findings, the full report and both order snapshots.

## Gate tests in the Linux worker image (2026-12-07)

The final review asked for the browser gate tests to run once inside the worker image, not only on macOS.

- **Image.** Built from commit d7243db (`git archive d7243db | docker build --build-arg BROWSER_CHANNEL=chromium -t mandacaru-gatecheck:d7243db -`), on an arm64 (aarch64) host, so the browser is full Chromium 156.0.8078.4 from Playwright 1.64.1, not Google Chrome stable. The image was removed afterwards; no compose service, container, volume or network of any stack was used.
- **Run.** `docker run --rm --init --shm-size 1g --security-opt seccomp=seccomp_profile.json` (the site-worker's settings), as the image's `mandacaru` user. pytest and pytest-asyncio were installed with `pip install --user` inside the throwaway container, then `python3 -m pytest -p no:cacheprovider -rs tests/test_checkout_gate.py tests/test_checkout_check.py`.
- **Result.** 94 passed, 0 skipped, 0 failed, in 7 min 22 s (46 in `test_checkout_gate.py`, 48 in `test_checkout_check.py`). With `-rs` no skip was reported, so every browser test launched Chromium inside the sandboxed container.
- **amd64 with Chrome stable (the droplet's build).** Covered later the same day; see the next section.

## Gate tests in the amd64 image with Chrome stable (2026-12-07)

- **Image.** Built from commit d5a9b61 (`git archive d5a9b61 | docker build --platform linux/amd64 --build-arg BROWSER_CHANNEL=chrome -t mandacaru-gatecheck-amd64:d5a9b61 -`), the droplet's build: x86_64, Google Chrome 158.0.8127.107 (stable channel). It ran under OrbStack's amd64 emulation on an arm64 Mac, not on amd64 hardware. The image was removed afterwards; no compose service, container, volume or network of any stack was used.
- **Run.** The same `docker run --rm --init --shm-size 1g --security-opt seccomp=seccomp_profile.json` settings, as `mandacaru`, from `/app/mandacaru`. The two test files hard-code full Chromium (`channel="chromium"`), which this image doesn't have: run as they are, 45 passed and 51 skipped. Inside the throwaway container only, they were pointed at `channel="chrome"` (`sed` on the container's copies; the repo is unchanged), then `python3 -m pytest -p no:cacheprovider -rs tests/test_checkout_gate.py tests/test_checkout_check.py`.
- **Result.** 95 passed, 1 skipped, 0 failed, in 9 min 18 s. The skip is the default-build test (`channel` None, chrome-headless-shell), which this image doesn't ship.

## Migration 0003 against Postgres

`0003_site_host` had only run against SQLite in the tests. It was run against a throwaway `postgres:15-alpine` container (the main compose file's image), `mandacaru-migcheck-b4246147`. The container was bound to `127.0.0.1` on a free port, had no named volume, and was removed with `docker rm -f -v` afterwards. `DATABASE_URL=postgresql://mig:mig@127.0.0.1:<port>/mig`, run from the repo root with `python3 -m alembic -c alembic.ini`:

```
$ alembic upgrade head
Running upgrade  -> 0001, initial schema
Running upgrade 0001 -> 0002, scan_jobs.kind: url or site
Running upgrade 0002 -> 0003, scan_jobs.site_host: the site a survey is about, to find the previous checkout run of the same site
scan_jobs columns: id target_url profile status error created_at updated_at kind site_host
indexes:           scan_jobs_pkey ix_scan_jobs_status ix_scan_jobs_site_host
$ alembic downgrade -1
Running downgrade 0003 -> 0002, scan_jobs.site_host: ...
current: 0002
scan_jobs columns: id target_url profile status error created_at updated_at kind
indexes:           scan_jobs_pkey ix_scan_jobs_status
$ alembic upgrade head
Running upgrade 0002 -> 0003, scan_jobs.site_host: ...
current: 0003 (head)
scan_jobs columns: id target_url profile status error created_at updated_at kind site_host
indexes:           scan_jobs_pkey ix_scan_jobs_status ix_scan_jobs_site_host
```

## Dashboard

The main Mandacaru stack was not started. The built dashboard (`npm run build`, served by `npx vite preview`) was loaded in Playwright's Chromium, with every `http://localhost:8000` call routed to fixtures. The fixtures are real results of this run, put through the API's own `serialize_result()` over the worker's `metadata_json` dict:

- **Finding.** `block-fakeform-chromium`, compared with the clean run the way the worker's `_compare_checkout` does: one new script, tied to a finding.
- **Clean.** `block-off-chromium`, as a first check.
- **Stopped.** The clean result, edited to stop at the cart ("The product couldn't be added to the cart").
- **Skipped.** The clean result, edited to an old WooCommerce ("Skipped: this check runs on WooCommerce 10.8 or later").

The stopped and skipped states are edits of a real result, not live runs.

The finding and clean images are the top of the section; the full sections are 4 000–6 500 px tall.

| | Desktop (1440) | Phone (375) |
|---|---|---|
| Finding | ![](img/checkout-check/checkout-finding-desktop.png) | ![](img/checkout-check/checkout-finding-mobile.png) |
| Clean | ![](img/checkout-check/checkout-clean-desktop.png) | ![](img/checkout-check/checkout-clean-mobile.png) |
| Stopped | ![](img/checkout-check/checkout-stopped-desktop.png) | ![](img/checkout-check/checkout-stopped-mobile.png) |
| Skipped | ![](img/checkout-check/checkout-skipped-desktop.png) | ![](img/checkout-check/checkout-skipped-mobile.png) |
| Form checkbox | ![](img/checkout-check/form-checkbox-desktop.png) ![](img/checkout-check/form-checkbox-ticked-desktop.png) | ![](img/checkout-check/form-checkbox-mobile.png) ![](img/checkout-check/form-checkbox-ticked-mobile.png) |

Nothing is broken and nothing was changed.

- The native checkbox shows on the charcoal ground, unticked, and takes the rust accent when ticked.
- Long script URLs wrap inside their rows at 375 px.

One thing to look at later: every store script is listed open (59 on this store, under "Your site"). The section is then several screens long, and the one script that matters sits above that list. Folding the store's own unchanged scripts would help.

## WooPayments checklist

This runs only with the user, on a WooPayments store in test mode that they name. It was run once, on 2026-12-07; the results follow the list.

1. **The guard holds with WooPayments' card iframe on the page.**
   - `guard.confirmed` is true, the gate saw the provider's out-of-process frame, and Place Order is clicked with `order_request_failed: true`.
   - Without a confirmed gate, the report must say "Place Order wasn't clicked: the order guard isn't available".
2. **No order appears in the store's admin.** Check WooCommerce → Orders, all statuses including drafts, before and after, and compare with the store's own count. `check_checkout_run.py` refuses non-loopback stores on purpose, so this is a manual before/after on that store.
3. **Nothing is typed into the provider's frame.**
   - `card_typed` is false when the page has no card input of its own; WooPayments' card form is only its iframe.
   - `filled` lists no card fields.
   - The provider frame's own requests show no test card number.
4. **WooPayments' scripts and requests are labelled as a payment provider and raise no finding.** That covers `js.stripe.com`, `*.stripe.com` and WooPayments' own hosts in the checkout scripts list, and its Stripe requests count as `provider` in `card_match.request_class`. (Since the final review, `*.wordpress.com` is no longer a provider there: a card sent to any wordpress.com host is `card_exfil`. WooPayments sends none from the browser.)
5. **A skimmer fixture on that store, only with the user's go-ahead.** Without it, run only the clean pass.
6. **Where the hosted store's WooCommerce version can be read.** The run reads the version from a `generator` meta tag, else a core asset's `ver=` under `/plugins/woocommerce/`. Hosted stores (WordPress.com, Jetpack's CDN) may serve WooCommerce's assets from `c0.wp.com/p/woocommerce/<version>/…` or as concatenated URLs without `ver=`, and may drop the generator tag.
   - Record which source, if any, gave the version on that store.
   - If neither does, propose `c0.wp.com/p/woocommerce/<version>/` as a third reading source in `woo.woocommerce_version`. That source would rank below the generator tag and keep the lowest reading. Otherwise most fleet stores would be skipped as "couldn't read the WooCommerce version".

### Results on the WooPayments test-mode store (2026-12-07)

The user named a WordPress.com-hosted staging store (`*.wpcomstaging.com`). Its served config showed WooPayments in test mode (`testMode: true`, a `pk_test_` key). One run, no skimmer, full Chromium 148, test card ending 4444, through `tools/woo-testbed/spike/remote_checkout_run.py` (not committed: `SiteScanner(engine).scan(store, checkout=True)` with the worker's default egress policy). It took 26 s. `state` was `ran`, there were no findings, and the summary was "No card theft was seen under these conditions."

1. **Guard.** `guard.confirmed` was true with WooPayments' card iframe on the page, and Place Order was clicked at an uncovered point. The page never sent an order request, though: WooPayments checks its own card element before submitting, and that element was empty, so the record is `no_submit: true`, `order_request_failed: false`, note "Place Order didn't submit" (since the final review the report says "Place Order didn't send an order: the payment provider's own card form was left empty", and Place Order reads "clicked; no order request was sent"). The guard failed 11 other requests after arming. So on a WooPayments store the guard is armed and confirmed but the order request it exists to stop never comes; WooPayments' own check stops first.
2. **No order.** The user counted the store's orders in WooCommerce → Orders before (0) and after (0, the empty "When you receive a new order" state). That screen doesn't list `checkout-draft` orders; no order request was sent, and across the 24 local runs the block checkout created no draft either.
3. **Nothing typed into the provider's frame.** `card_typed` false, `filled` lists the billing fields and email only, and the method was `woocommerce_payments`. The test number was never on the page, so no request could carry it.
4. **Labels.** `js.stripe.com` (2 scripts) is `provider` and `cdn.sift.com` (loaded by WooPayments' `blocks-checkout.js`) a known vendor; 50 scripts are the store's own. WordPress.com's platform scripts (`s0.wp.com` bilmur, `stats.wp.com`, `blackbox-api.wp.com`) were `unknown`. None raised a finding. Since the final review they are labelled "WordPress.com" by exact host (a label only, never a provider).
5. **Skimmer fixture.** Not run; the user did not ask for one.
6. **Version.** WooCommerce 11.3.1, read from a core asset's `ver=` (`source: asset`). The store has no generator tag and does not serve WooCommerce from `c0.wp.com`, so the third reading source isn't needed here; other WordPress.com stores may still differ.

The run also logged `[checkout-gate] resume failed: No session with given id` once, from a target that went away while paused; the run was unaffected.


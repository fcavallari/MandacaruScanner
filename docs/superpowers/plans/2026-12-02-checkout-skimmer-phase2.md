# Checkout Skimmer Check, Phase 2 (Checkout Test Run) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An opt-in checkout test run in the site survey: put a product in a WooCommerce store's cart, load the checkout, try the payment methods, fill the form with test details and a published test card, click Place Order while every order request is blocked, and report card theft, card reads by outside code, covered Place Order buttons, the checkout's script list and what changed since the last run.

**Architecture:** The run is one more load in the site survey's context pool. It reuses the per-load pipeline (`_scan_in_context`) through a new `LoadOptions.checkout` driver, so YARA, runtime-code capture, card-insertion hooks and script collection apply unchanged. A new `CheckoutGate` replaces `EgressGuard` for that one context: it attaches CDP `Fetch` to the page, its cross-site iframes and its shared workers, records every request, and after arming fails every non-GET. New pure modules match the card number in requests, build the script list and its diff, and turn the run's record into finding blocks and a report section.

**Tech Stack:** Python 3.9, Playwright (Chromium/Chrome over CDP), FastAPI, Celery, SQLAlchemy + Alembic (Postgres JSONB), React + TypeScript (Vite, Tailwind).

**Spec:** `/Users/fioa8c/WORK/MandacaruScanner/pnakotic/docs/superpowers/specs/2026-11-10-checkout-skimmer-check-design.md` (an absolute path, because the worktree won't have it). The relevant parts are §4.2–§4.8, §5, §6 and §9.8–§9.11, as revised and approved on 2026-12-02. The spec is git-ignored: read it there and never force-add it. Also read `docs/checkout-spike-findings.md` (on `main`), especially Q4, Q5 and "What this changes in the design".

## Global Constraints

- Work in a git worktree off `origin/main` on branch `checkout-skimmer-phase2`. **The worktree's directory must be named `mandacaru`**, because the package is imported as `mandacaru.src...` with the parent directory on `sys.path` (CLAUDE.md, "Import path"). Copy this plan into the worktree and commit it as the first commit. Then delete the untracked copy in the main checkout, `~/WORK/MandacaruScanner/pnakotic/docs/superpowers/plans/`. In phase 1 the same leftover copy blocked the merge.
- Never change `WEIGHTS`, the exact-sum scorer tests, or the URL probe's behaviour. Every new signal lives only in the site survey's checkout test run.
- The run is off unless `POST /site-scan` gets `"checkout": true`. A normal survey must not add to the cart, type into a form or click Place Order. Nothing in this plan schedules scans.
- The run happens only when the store's WooCommerce version reads **10.8.0 or later**. A lower version, or no readable version, stops the run before it touches the cart, with "Skipped: this check runs on WooCommerce 10.8 or later" or "Skipped: couldn't read the WooCommerce version".
- **Fail closed.** Place Order is clicked only when `CheckoutGate.confirmed` is true and the gate is armed. Clicking without a confirmed gate is a bug that blocks shipping. Without a confirmed gate the report says "Place Order wasn't clicked: the order guard isn't available".
- The order requests the gate must fail after arming are `POST /wc/store/v1/checkout` (block) and `POST /?wc-ajax=checkout` (classic). After arming, every request whose method isn't GET, HEAD or OPTIONS is recorded, then failed with `Fetch.failRequest` (`errorReason: "BlockedByClient"`).
- The run never types into a payment provider's frame. Card details go only into card inputs in the top document (`card_watch.CARD_SELECTOR`).
- Test card numbers are published test numbers only, rotated: `5555555555554444`, `4000056655665556`, `6011111111111117`, `5200828282828210`. **Never** `4111111111111111` or `4242424242424242`, and never a generated number. Expiry 12/34, CVC `123`.
- The fake billing details are fixed: first name `Mandacaru`, last name `Check`, address `1 Test Street`, city `Testville`, postcode `10001`, phone `5555550100`, email `checkout-check@checkout-check.invalid`. Don't change the country.
- The run uses the `default` desktop profile, one context, and its own deadline of **90 s** inside the survey's existing 150 s budget. Celery's limits (soft 240 s, hard 300 s) are unchanged.
- At most **5** payment methods are tried. After clicking, wait **5 s**.
- Bounds: everything page-supplied is attacker input.
  - URLs stored in a report are cut to 300 characters.
  - Up to 2 000 requests are recorded per run, and 65 536 bytes of each request body are read for matching. Bodies are never stored.
  - The report keeps at most 20 card hits and at most 300 checkout scripts; the rest are counted.
  - A card snippet is a window of at most 600 bytes with the number masked to its last four digits.
- Store no script or page bodies. Store only hashes, URLs and bounded snippets.
- Requests to known payment providers (`code_origin.PAYMENT_PROVIDERS`) are never card theft. These store routes are exempt from the card-number check: `/wc/store/v1/checkout`, `/wc/store/v1/batch`, `/wc/store/v1/cart` and paths under it, `?wc-ajax=checkout` and `?wc-ajax=update_order_review`. On the store's own site the route may sit under `/wp-json` or come as `?rest_route=`.
- Attribution ("whose code it is") stays `code_origin` as it is, best effort. Don't extend it in this plan.
- Copy follows CLAUDE.md: report text is plain language, the field-station voice stays in the chrome, and verdict words stay literal. Never write "Your checkout is clean". With no checkout finding the line is "No card theft was seen under these conditions." followed by the conditions.
- New result data goes in three places: the worker's `metadata_json`, `serialize_result()`, and `ScanResultData` in `frontend/src/lib/api.ts`.
- The browser tests for the gate must run in **full Chromium** (`channel="chromium"`), the shipped build's behaviour, and skip when it can't launch. chrome-headless-shell keeps cross-site iframes in process and hides the gap.

## Review Focus

1. **A checkout behind a login, a coming-soon page or a bot check.** Expected: the run stops before filling, says why ("login required", "the store isn't open", "a bot check"), and the site verdict doesn't change. This is pinned in Task 7.
2. **A store with only variable or sold-out products.** Expected: "no purchasable product", and the cart is never touched beyond one add attempt. This is pinned in Tasks 3 and 7.
3. **Place Order disabled until a terms box is ticked.** Expected: the run ticks the terms box, then clicks. If the button is still disabled, or the click sends no order request, the report says "Place Order didn't submit". This is pinned in Task 8.
4. **The survey budget runs out mid-run.** Expected: the run's context is closed, the Checkout section says "didn't finish", and a site that would read Clean is not downgraded by the unfinished run alone. This is pinned in Task 9.
5. **A classic checkout re-renders its payment list after each selection** (WooCommerce's `update_order_review`). Expected: methods are re-queried by value each time, at most 5 are tried, and none is tried twice. This is pinned in Task 8.

---

### Task 1: Measure the gate options and decide (go/no-go)

The spike proved that a second CDP connection with auto-attach blocks every sender. It also showed the debugging port can't be used in a shared worker container. This task measures the remaining options in the shipped build and records the decision. Task 2 builds on it.

**Files:**
- Create: `tools/woo-testbed/spike/gate_options.py` (reuse `q5_fetch_reach.py`'s third-origin server and senders, importing from `spike_common.py`, or copying what can't be imported)
- Create: `docs/checkout-gate-measurement.md`

**Interfaces:**
- Produces: a decision recorded in `docs/checkout-gate-measurement.md` under "Decision", naming one mechanism (or "no-go"), plus the exact CDP calls it needs, for Task 2.

- [ ] **Step 1: Write `gate_options.py` with these modes**, each in a fresh browser, `channel="chromium"`, and also `channel="chrome"` when Chrome is installed:
  - `R`: Playwright `context.route("**/*")`, aborting non-GET after a "go" message. Record whether out-of-process iframe requests, their dedicated workers, SharedWorker requests, `sendBeacon` and a form submit reach the handler.
  - `PB`: `browser.new_browser_cdp_session()` with `Target.setAutoAttach {autoAttach: true, flatten: true, waitForDebuggerOnStart: true, filter: [{type: "page"}, {type: "iframe"}, {type: "shared_worker"}]}`. The question is whether child sessions can be addressed from Python Playwright at all.
  - `NF`: the same with `flatten: false`, driving each child through `Target.sendMessageToTarget` and reading `Target.receivedMessageFromTarget` on the page's and the browser's Playwright CDP sessions.
  - `PIPE`: is a second CDP connection over a pipe possible while Playwright holds the browser's own pipe (`--remote-debugging-pipe` takes fds 3/4)? Answer with a test, not a reading of docs.
  - `WS`: after arming, does `Network.setBlockedURLs {urls: ["ws://*", "wss://*"]}` on the page and iframe sessions stop a new WebSocket from the page and from the iframe? Use a tiny WebSocket endpoint on the third-origin server.
  - Also, for each mode that passes: run a second, unguarded context in the same browser loading the same page. Its POSTs must all arrive and its targets must not be held paused (browserContextId scoping).
- [ ] **Step 2: Run it.** `cd tools/woo-testbed/spike && python3 gate_options.py run1`. Expected output: one table per mode listing each sender as `passed` (left before arming), `blocked` (failed after arming) or `LEAKED` (left after arming), plus WebSocket and second-context results. The server's request log is the ground truth.
- [ ] **Step 3: Write `docs/checkout-gate-measurement.md`.**
  - Include the tables, the Chrome and Chromium versions, and the date.
  - Under "Decision", name the first mode that passes all three tests:
    1. no sender is `LEAKED` (main frame, cross-site iframe, its worker, SharedWorker, beacon, form);
    2. the second context is untouched;
    3. **the gate can prove its own coverage**: it can tell, per page, iframe and shared-worker target, that the target arrived paused and that interception was in place before it ran. Spec §4.5's "confirmed" depends on that proof.

    A mode that blocks everything but can't prove it (`R` alone, since Playwright's routing exposes no per-target state) doesn't pass on its own. Prefer `NF` over `PIPE`. `R` counts only if combined with a CDP mechanism that supplies the proof.
  - Measure the winning mode once more under the real `engine.launch_options` (with the SOCKS proxy on). The spike ran without it.
  - Also record which WebSocket mechanism works, and measure both options rather than assuming one: `Network.setBlockedURLs`, and a dedicated `EgressProxy` for the run's context (`browser.new_context(proxy=...)`) that refuses every new connection once armed.
  - If no mode passes, write "no-go" with the evidence. The plan still continues: Task 2 builds a gate whose `confirmed` is always false, so the run never clicks.
- [ ] **Step 4: Commit.**
```bash
git add tools/woo-testbed/spike/gate_options.py docs/checkout-gate-measurement.md
git commit -m "Measure order-guard options in the shipped build and record the decision"
```

### Task 2: `CheckoutGate`

**Files:**
- Create: `src/scanner/checkout_gate.py`
- Create: `tests/test_checkout_gate.py`
- Modify: `tests/_support.py` (a `gate_server` fixture: the Q5 sender page on `127.0.0.1` with a `localhost` iframe, which is a different site, plus `/hit` counting every request by method and `from`)

**Interfaces:**
- Consumes: the decision from Task 1, and `netguard.url_is_allowed`, as `EgressGuard` uses it.
- Produces:
  - `class CheckoutGate` with `__init__(self, browser, ctx, host_allowed: HostCheck, max_requests: int = 2000)`.
  - `async def prepare(self) -> None`, called before `ctx.new_page()`.
  - `async def start(self, page) -> CDPSession`, called before `goto`. It returns the page session the engine uses as `cdp`.
  - `def arm(self) -> None`.
  - Properties: `confirmed: bool`, `armed: bool`, `blocked_hosts: List[str]` (same meaning as `EgressGuard.blocked_hosts`), `requests: List[GateRequest]`, `dropped: int`, `failed_after_arm: List[GateRequest]`.
  - `@dataclass GateRequest(url: str, method: str, body: bytes, phase: str, target: str, resource_type: str, method_override: Optional[str] = None)`. `method_override` is the request's `X-HTTP-Method-Override` header, or the `_method` query, cut to 10 characters. The block checkout sends its totals update as a POST to `/wc/store/v1/checkout` with `X-HTTP-Method-Override: PUT`, and that is not an order. `phase` is `"before"` or `"after"` arming, `target` is `"page"`, `"iframe"`, `"worker"` or `"shared_worker"`, and `body` is cut at 65 536 bytes. WebSocket frames the page sends (`Network.webSocketFrameSent` on each covered target, with `Network.enable`) are recorded as `GateRequest(method="WEBSOCKET", url=<socket URL>, body=<payload>)`, so §4.6's "or in a WebSocket frame" is matched like any request.
  - Constants: `MAX_BODY_BYTES = 65536`, `SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}`.

- [ ] **Step 1: Write the failing tests** in `tests/test_checkout_gate.py`. Each one launches full Chromium (`channel="chromium"`) with `engine.launch_options` minus the proxy, and skips when it can't launch.
```python
def test_gate_blocks_every_non_get_after_arming(gate_server): ...
    # load the sender page in a context with the gate, wait for start-up POSTs, gate.arm(), post "go"
    # assert server hits after arming: no POST from main-fetch, main-beacon, main-blob-worker,
    #   iframe-fetch, iframe-beacon, iframe-form, iframe-worker, shared-worker
    # assert the GET controls (iframe-get, iframe-worker-get) did arrive
    assert gate.confirmed is True
    assert {r.target for r in gate.failed_after_arm} >= {"page", "iframe", "shared_worker"}
def test_gate_records_start_up_posts_with_bodies(gate_server): ...
    # every start-up POST is in gate.requests with phase "before" and its body bytes
def test_gate_leaves_other_contexts_alone(gate_server): ...
    # a second context without a gate in the same browser: all its POSTs arrive after the first gate is armed
def test_gate_enforces_the_egress_policy(gate_server): ...
    # host_allowed rejects "localhost": the iframe's requests fail and "localhost" is in gate.blocked_hosts
def test_gate_unconfirmed_when_a_target_ran_before_fetch(gate_server, monkeypatch): ...
    # force one attached target to report waitingForDebugger False (the spike's mode B0): confirmed is False
def test_gate_refuses_websockets_after_arming(gate_server): ...
    # a new WebSocket after arming never reaches the server
def test_gate_records_websocket_frames_before_arming(gate_server): ...
    # a frame sent on a socket opened before arming is in gate.requests with method "WEBSOCKET" and its payload
```
- [ ] **Step 2: Run the tests to check they fail.** `python3 -m pytest tests/test_checkout_gate.py -v`. Expected: an ImportError on `checkout_gate`.
- [ ] **Step 3: Implement `CheckoutGate`** with the Task 1 mechanism.
  - Rules from the spec: auto-attach is on with `waitForDebuggerOnStart` before the first navigation. Each page, iframe and shared-worker target must arrive with `waitingForDebugger: true` and get a successful `Fetch.enable` (`requestStage: "Request"`) before `Runtime.runIfWaitingForDebugger`. `confirmed` is false the moment any of these fails, and it never turns true again.
  - Dedicated `worker` targets have no Fetch domain; they count as covered by their owning frame.
  - Targets of other browser contexts are resumed untouched and detached.
  - Each paused request: check the host the same way as `EgressGuard._handle`. Record the request; its body comes from `request.postDataEntries` (base64 `bytes`) when present, else `request.postData`. Then, if armed and the method isn't in `SAFE_METHODS`, fail it. Otherwise continue it.
  - Never leave a request paused: on an exception, fail it.
- [ ] **Step 4: Run the tests to check they pass.** `python3 -m pytest tests/test_checkout_gate.py -v`. Expected: PASS, or every test SKIPPED where full Chromium can't launch. If Task 1 was a no-go, only the policy and unconfirmed tests run, and the others are marked `xfail(reason="no-go, docs/checkout-gate-measurement.md")`.
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/checkout_gate.py tests/test_checkout_gate.py tests/_support.py
git commit -m "CheckoutGate: record every request, fail non-GET after arming, across frames and workers"
```

### Task 3: WooCommerce version, product and cart helpers

**Files:**
- Modify: `src/scanner/woo.py`
- Modify: `src/scanner/engine.py` (site mode stores `metadata["woocommerce_version"]`)
- Test: `tests/test_woo.py`, `tests/test_site_load.py`

**Interfaces:**
- Produces:
  - `MIN_CHECKOUT_VERSION = (10, 8, 0)`
  - `woocommerce_version(html: Optional[str]) -> Optional[dict]`, returning `{"version": "10.8.2", "parts": [10, 8, 2], "source": "generator" | "asset"}`.
  - `version_allows_checkout(found: Optional[dict]) -> Tuple[bool, Optional[str]]`, where the reason is `"old_version"` or `"no_version"`.
  - `products_query_url(root: str) -> str`
  - `pick_product(products: Any) -> Optional[dict]`, returning `{"id": int, "name": str, "price": str}`.
  - `add_to_cart_url(root: str, product_id: int) -> str`
  - `cart_item_count(cart: Any) -> int`
  - In site mode, the engine writes `result.metadata["woocommerce_version"]` (the dict or None).

- [ ] **Step 1: Write the failing tests** in `tests/test_woo.py`.
```python
def test_version_from_generator_tag():
    assert woocommerce_version('<meta name="generator" content="WooCommerce 10.8.2" />')["parts"] == [10, 8, 2]
def test_version_from_core_asset_only_not_extensions():
    html = ('<script src="/wp-content/plugins/woocommerce/assets/js/frontend/cart.min.js?ver=10.9.0"></script>'
            '<script src="/wp-content/plugins/woocommerce-gateway-stripe/x.js?ver=9.1.0"></script>')
    assert woocommerce_version(html) == {"version": "10.9.0", "parts": [10, 9, 0], "source": "asset"}
def test_generator_wins_over_assets_and_lowest_reading_wins_within_a_source(): ...
def test_version_gate():
    assert version_allows_checkout({"parts": [10, 8, 0]}) == (True, None)
    assert version_allows_checkout({"parts": [10, 7, 9]}) == (False, "old_version")
    assert version_allows_checkout(None) == (False, "no_version")
def test_products_query_and_pick_skip_sold_out():
    assert products_query_url("https://s.test/") == ("https://s.test/wp-json/wc/store/v1/products"
        "?type=simple&stock_status=instock&orderby=price&order=asc")
    items = [{"id": 1, "name": "A", "is_in_stock": False, "is_purchasable": True, "prices": {"price": "100"}},
             {"id": 2, "name": "B", "is_in_stock": True, "is_purchasable": True, "prices": {"price": "200"}}]
    assert pick_product(items)["id"] == 2
    assert pick_product({"code": "rest_no_route"}) is None
def test_add_to_cart_url_is_built_not_taken_from_the_api():
    assert add_to_cart_url("https://s.test/", 2) == "https://s.test/?add-to-cart=2"
def test_cart_item_count():
    assert cart_item_count({"items_count": 1}) == 1
    assert cart_item_count("junk") == 0
```
In `tests/test_site_load.py`, `test_site_load_reads_woocommerce_version` covers a served page with the generator tag, and checks that `metadata["woocommerce_version"]["source"] == "generator"`.
- [ ] **Step 2: Run the tests to check they fail.** `python3 -m pytest tests/test_woo.py -v`. Expected: ImportError.
- [ ] **Step 3: Implement.**
  - Bounded regexes over the first `MAX_CHARS`.
  - The generator tag is matched only as `content="WooCommerce <d>.<d>(.<d>)?"`.
  - An asset counts only under `/plugins/woocommerce/`, with `ver=<d>.<d>(.<d>)?`.
  - In the engine's site branch, add `"woocommerce_version": woocommerce_version(served_text)` next to `"woocommerce"`.
- [ ] **Step 4: Run the tests to check they pass.** `python3 -m pytest tests/test_woo.py tests/test_site_load.py -k "woo or version" -v`. Expected: PASS.
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/woo.py src/scanner/engine.py tests/test_woo.py tests/test_site_load.py
git commit -m "Read the WooCommerce version; product, add-to-cart and cart helpers for the checkout run"
```

### Task 4: Card-number matching and request classes

**Files:**
- Create: `src/scanner/card_match.py`
- Test: `tests/test_card_match.py`

**Interfaces:**
- Consumes: `code_origin.PAYMENT_PROVIDERS` and `site_identity.on_site` / `same_domain`.
- Produces:
  - `TEST_CARDS: Tuple[str, ...]` (the four numbers above, in order)
  - `pick_test_card(seed: str) -> str`: deterministic by seed (the job id), rotating.
  - `find_card(data: bytes, number: str) -> Optional[Tuple[str, int]]`: `(encoding, offset)`, where the encoding is `"plain"`, `"spaced"`, `"url"` or `"base64"`.
  - `request_class(url: str, store_host: str) -> str`: one of `"provider"`, `"store_checkout"`, `"store_other"` or `"other"`.
  - `masked_window(data: bytes, offset: int, length: int, number: str) -> dict`: a `cut_snippet`-shaped dict with every occurrence of the number, in any of the four forms, replaced by `••••••••••••` plus the last four digits.
  - `card_hits(requests: List[GateRequest], number: str, store_host: str, limit: int = 20) -> Tuple[List[dict], int]`: scans the URL and body of every request. Each hit is `{"class", "host", "url" (≤300), "method", "phase", "encoding", "snippet"}`, plus a count of hits beyond the limit. Requests of class `provider` or `store_checkout` are skipped.

- [ ] **Step 1: Write the failing tests.**
```python
def test_test_cards_are_luhn_valid_and_exclude_fixture_numbers():
    assert all(_luhn(n) for n in TEST_CARDS)
    assert "4111111111111111" not in TEST_CARDS and "4242424242424242" not in TEST_CARDS
def test_find_card_plain_spaced_url_base64():
    n = "5555555555554444"
    assert find_card(b"x=5555555555554444", n)[0] == "plain"
    assert find_card(b"cc=5555 5555 5555 4444", n)[0] == "spaced"
    assert find_card(b"d=5555%205555%205555%204444", n)[0] == "url"
    assert find_card(b"number=5555+5555+5555+4444&cvc=123", n)[0] == "url"  # form-encoded spaces
    for prefix in (b"", b"a", b"ab"):  # all three base64 alignments
        blob = base64.b64encode(prefix + b'{"cc":"5555555555554444"}')
        assert find_card(blob, n)[0] == "base64"
        spaced = base64.b64encode(prefix + b'{"cc":"5555 5555 5555 4444"}')
        assert find_card(spaced, n)[0] == "base64"
    assert find_card(base64.urlsafe_b64encode(b"x5555555555554444"), n)[0] == "base64"
def test_xor_send_is_not_found():
    assert find_card(bytes(b ^ 0x5A for b in b"5555555555554444"), "5555555555554444") is None
def test_request_classes():
    assert request_class("https://m.stripe.com/6", "shop.test") == "provider"
    assert request_class("https://shop.test/wp-json/wc/store/v1/checkout", "shop.test") == "store_checkout"
    assert request_class("https://shop.test/?wc-ajax=update_order_review", "shop.test") == "store_checkout"
    assert request_class("https://shop.test/?rest_route=/wc/store/v1/batch", "shop.test") == "store_checkout"
    assert request_class("https://shop.test/wp-admin/admin-ajax.php", "shop.test") == "store_other"
    assert request_class("https://evil.test/c.php", "shop.test") == "other"
def test_masked_window_never_contains_the_number(): ...
def test_card_hits_cap_and_skip(): ...  # 25 hits -> 20 kept, 5 counted; a provider hit and a store_checkout hit skipped
```
- [ ] **Step 2: Run the tests to check they fail.** `python3 -m pytest tests/test_card_match.py -v`. Expected: ImportError.
- [ ] **Step 3: Implement.**
  - The number's text forms are: plain digits; spaced 4-4-4-4; `%20`-joined; `+`-joined.
  - For base64, encode the plain and the spaced form with each of the three leading-byte offsets, drop the edge characters that depend on the neighbours, and search for each core in the standard and the URL-safe alphabet.
  - All searches use `bytes.find`, which keeps them linear.
- [ ] **Step 4: Run the tests to check they pass.** Expected: PASS.
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/card_match.py tests/test_card_match.py
git commit -m "Find the test card number in requests (plain, spaced, URL-encoded, base64) and classify where they go"
```

### Task 5: Card-read hooks and checkout DOM probes

**Files:**
- Create: `src/scanner/card_read.py`
- Test: `tests/test_card_read.py` (pure summary tests), plus browser tests in `tests/test_site_load.py`
- Modify: `tests/_support.py` (`CARD_PAGES` entries: a page whose off-site script reads a filled card input's `value`; one where the store's own inline jQuery-shaped code reads it; one with an overlay over a `#place_order` button)

**Interfaces:**
- Consumes: `behavior.HOOK_PRELUDE`, `card_watch.CARD_SELECTOR`, `code_origin.parse_stack` / `judge_stack` / `trusted_inline_hashes`, and `EvalCapture.positions_at`.
- Produces:
  - `class CardReadWatcher`: `attach(ctx)` runs before `new_page`, and `warm_up(page)` makes one binding round trip, so the eval-capture seal knows Playwright's delivery script (CLAUDE.md: "a new recorder with its own binding must be added to that warm-up"). It also has `events` and `dropped`.
  - The page-side hooks, all via `HOOK_PRELUDE.wrap` so they stay native-looking:
    - the `HTMLInputElement.prototype.value` getter;
    - the `FormData` constructor, when its form holds a card input;
    - `EventTarget.prototype.addEventListener` for `keydown`, `keyup`, `keypress`, `input` and `change` on a card input.

    A hook reports only when the input matches `CARD_SELECTOR` and holds 12 or more digits. It reports `{via, stack}`, never the value.
  - `summarize_reads(events, site_host, page_url, served, parsed, charset) -> dict`, returning `{"reads": [{via, owner, vendors, frames, first_unknown, verified}], "dropped": int}`. It is judged exactly like `card_watch.summarize` judges insertions. At most 20 reads are kept, and repeated identical stacks are counted.
  - `async def checkout_snapshot(cdp, frame_id: str) -> dict`, run in a fresh isolated world (as `engine._document_charset` does). It returns `{"card_inputs": int, "provider_frames": [{"host": str, "visible": bool}]}`. A frame counts as a provider's when its host is under `PAYMENT_PROVIDERS`, and as visible when it has a non-zero box and isn't `display:none`, `visibility:hidden` or `opacity:0`.
  - `async def place_order_cover(cdp, frame_id: str, selector: str) -> dict`, in the same kind of isolated world. It returns `{"point": [x, y] | None, "covered": bool, "by": str}`. The point is the button's centre. It is covered when `elementFromPoint` isn't the button or inside it, or when a positioned element with z-index ≥ 100 covers at least half the button's area. `by` is the covering element's `tag#id.class`, at most 100 characters.

- [ ] **Step 1: Write the failing tests.** The browser tests here drive a bare Playwright context (attach `CardReadWatcher` and the `CardWatcher`'s prelude themselves, then `new_page`). The engine wiring comes in Task 7.
  - `test_summarize_reads_unknown_owner_is_kept` and `test_summarize_reads_store_owner_and_vendor` (pure, hand-made stacks in the `card_watch` test style).
  - Browser tests in `test_site_load.py`:
    - `test_card_read_by_offsite_script_is_unknown`: fill the input via `locator.fill`, then let the page's timer read it; the owner is `"unknown"`.
    - `test_card_read_by_store_inline_is_store`.
    - `test_card_read_hooks_are_invisible`: `HTMLInputElement.prototype.__lookupGetter__('value').toString()` contains `[native code]`.
    - `test_place_order_cover_detects_overlay` and `test_place_order_cover_clear_button`.
    - `test_checkout_snapshot_counts_hidden_provider_frame`.
- [ ] **Step 2: Run the tests to check they fail.** `python3 -m pytest tests/test_card_read.py tests/test_site_load.py -k "card_read or cover or snapshot" -v`. Expected: ImportError.
- [ ] **Step 3: Implement** `card_read.py`, following `card_watch.py`'s binding, event caps and summary layout.
- [ ] **Step 4: Run the tests to check they pass.** Expected: PASS, or SKIPPED without Chromium.
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/card_read.py tests/test_card_read.py tests/test_site_load.py tests/_support.py
git commit -m "Card-read hooks, Place Order cover check and checkout snapshot"
```

### Task 6: Checkout script list and changes

**Files:**
- Create: `src/scanner/checkout_scripts.py`
- Test: `tests/test_checkout_scripts.py`

**Interfaces:**
- Consumes: `ScriptTracer` records (`metadata["script_requests"]`), `ScriptCollector.scripts` (`[(url, body)]`), `code_origin.PAYMENT_PROVIDERS` / `KNOWN_VENDORS` and `site_identity.on_site`.
- Produces:
  - `MAX_SCRIPTS = 300`
  - `script_list(records: List[dict], bodies: List[Tuple[str, bytes]], store_host: str, page_url: str, method_from: Optional[int]) -> Tuple[List[dict], int]`. `method_from` is the index of the first tracer record made after the first payment-method selection. Each entry is:
    - `url` (≤300)
    - `host`
    - `group`: `"other"` or `"own"`
    - `label`: `"provider"`, `"vendor"`, `"own"` or `"unknown"`
    - `vendor`: the name or None
    - `loaded_by`: `"html"`, or the initiator URL or `"inline"`
    - `after_method`: bool
    - `sha256`: None when the body wasn't kept

    Inline scripts are never listed. The int is how many entries were left out past `MAX_SCRIPTS`.
  - `compare(current: List[dict], previous: Optional[List[dict]]) -> Tuple[List[dict], dict]`. Each entry gains a `change`: `"new"`, `"changed"`, `"unchanged"` or `"first"`, plus `"ver_from"`/`"ver_to"` when only `ver=` changed. Gone entries are appended with `change: "gone"`. The summary is `{"new": n, "changed": n, "gone": n, "first_check": bool}`.
  - `order(entries) -> List[dict]`: "other" before "own". Within each group: scripts tied to a finding (a `finding: true` flag the report sets), then new or changed ones, then unknown hosts, then the rest.

- [ ] **Step 1: Write the failing tests.**
```python
def test_new_gone_changed_unchanged(): ...
def test_changed_by_hash_same_url_without_query(): ...
def test_ver_bump_is_changed_not_new_plus_gone():
    cur = [_s("https://s.test/wp-content/plugins/x/a.js?ver=6.4.2")]
    prev = [_s("https://s.test/wp-content/plugins/x/a.js?ver=6.4.1")]
    out, summary = compare(cur, prev)
    assert out[0]["change"] == "changed" and out[0]["ver_from"] == "6.4.1" and out[0]["ver_to"] == "6.4.2"
    assert summary["gone"] == 0
def test_first_check_marks_nothing_new():
    out, summary = compare([_s("https://a.test/x.js")], None)
    assert out[0]["change"] == "first" and summary["first_check"] is True
def test_labels_and_inline_left_out(): ...
def test_cap_300_and_count(): ...
def test_after_method_flag(): ...
```
- [ ] **Step 2: Run the tests to check they fail.** Expected: ImportError.
- [ ] **Step 3: Implement** as pure functions with no I/O.
- [ ] **Step 4: Run the tests to check they pass.** Expected: PASS.
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/checkout_scripts.py tests/test_checkout_scripts.py
git commit -m "Checkout script list with labels, and new/changed/gone against the previous run"
```

### Task 7: The checkout driver, from the cart to the loaded checkout

**Files:**
- Create: `src/scanner/checkout_check.py`
- Modify: `src/scanner/engine.py`:
  - `LoadOptions.checkout: Optional["CheckoutDriver"] = None`;
  - with a driver, `CheckoutGate` replaces `EgressGuard` for the context, and `CardReadWatcher` attaches next to `CardWatcher` (also before the eval-capture seal);
  - `driver.prepare(ctx)` runs before `goto`;
  - `driver.exercise(page, cdp, gate, main_frame_id)` runs after the settle, before the analysis half;
  - the click probe is skipped.
- Modify: `tests/_support.py`, adding a `checkout_server` fixture. Store host `127.0.0.1`; `localhost` serves the "other site" scripts and the collector.
  - `/<flavour>/` homepage with WooCommerce markers and `<meta name="generator" content="WooCommerce 10.8.2">`. The flavour is `classic`, `block`, `old` (generator 10.7.0), `noversion`, `login` (checkout redirects to `/my-account/`), `soldout` or `variable`.
  - `/<flavour>/wp-json/wc/store/v1/products`, `/<flavour>/?add-to-cart=<id>` (sets a `cart=<id>` cookie, and refuses a second add while the cookie is set), and `/<flavour>/wp-json/wc/store/v1/cart`.
  - `/<flavour>/checkout/`: 302 to `/<flavour>/cart/` without the cookie. With it, a classic-shaped page (`form.checkout`, `#billing_*` inputs, `ul.wc_payment_methods` with `input[name=payment_method]` radios, the test gateway's card inputs inside `.payment_box`, `#terms`, `#place_order`) or a block-shaped page (`#email`, `#billing-*` / `#shipping-*` inputs, `input[name="radio-control-wc-payment-method-options"]`, `.wc-block-components-checkout-place-order-button`).
  - Order endpoints `?wc-ajax=checkout` and `wp-json/wc/store/v1/checkout` count **every** request by method in a dict the test reads. `?wc-ajax=update_order_review` and `/wc/store/v1/batch` answer `{}`.
  - `localhost/collect` records hits with their body.
- Test: `tests/test_checkout_check.py` (browser)

**Interfaces:**
- Consumes: `CheckoutGate` (Task 2), the `woo.py` helpers (Task 3), `pick_test_card` (Task 4) and `CardReadWatcher` (Task 5).
- Produces:
  - `class CheckoutDriver` with `__init__(self, root: str, store_host: str, card: str, deadline: float)`.
  - `async def prepare(self, ctx) -> bool`: Store API pick, add to cart once, check the cart. False means stop, with `self.stopped` set.
  - `async def exercise(self, page, cdp, gate, frame_id) -> None`.
  - `record: dict`, written by the engine to `result.metadata["checkout"]`:
    - `steps`: an ordered list of `{"step", "ok", "why"}`, where `step` is one of `product`, `cart`, `checkout`, `methods`, `fill`, `guard`, `click`;
    - `product`: `{name (≤100), price}`;
    - `kind`: `"classic"`, `"block"` or None;
    - `methods`: the method values tried (each ≤60, at most 5);
    - `filled`: the field names filled;
    - `card_last4`;
    - `clicked`: bool;
    - `order_request_failed`: bool;
    - `stopped`: None, or one of `"no_product"`, `"cart_empty"`, `"login"`, `"not_open"`, `"challenge"`, `"no_checkout"`, `"deadline"`.
  - The engine also stores `metadata["checkout_requests"]`: the gate's requests reduced to `card_match.card_hits(...)` output plus counts (`requests`, `dropped`, `blocked_after_arm`). Raw bodies never reach the metadata.
  - `STOP_REASONS: Dict[str, str]`, the report copy for each `stopped` value: "No purchasable product", "The product couldn't be added to the cart", "The checkout asks visitors to log in", "The store isn't open to visitors", "A bot check kept the check out", "The checkout page didn't load", "The check ran out of time".

- [ ] **Step 1: Write the failing tests** in `tests/test_checkout_check.py`. Each runs the engine's `_scan_in_context` against `checkout_server` with `LoadOptions(site=True, checkout=CheckoutDriver(...))`.
```python
def test_reaches_block_checkout_with_one_cart_item(checkout_server): ...
    # record["kind"] == "block"; steps product/cart/checkout ok; the cart cookie was set exactly once
def test_reaches_classic_checkout(checkout_server): ...
def test_no_purchasable_product_stops_before_cart(checkout_server): ...  # flavours soldout and variable -> stopped "no_product"; no add-to-cart hit
def test_login_redirect_stops(checkout_server): ...  # stopped "login"; no fill
def test_coming_soon_and_challenge_stop(checkout_server): ...  # flavours "soon" (body class coming-soon) and "cf" (a Cloudflare-shaped challenge) -> "not_open", "challenge"
def test_add_to_cart_is_never_loaded_twice(checkout_server): ...
def test_follows_the_carts_checkout_link_to_a_translated_slug(checkout_server): ...
    # flavour "kasse": the cart page's a.checkout-button points to /kasse/kasse/ (no /checkout/ route exists) -> kind found
def test_prepare_stop_does_not_navigate(checkout_server): ...  # soldout: no goto to any checkout URL; checkout_prepare_only True
```
- [ ] **Step 2: Run the tests to check they fail.** `python3 -m pytest tests/test_checkout_check.py -v`. Expected: ImportError.
- [ ] **Step 3: Implement.**
  - `prepare` uses `ctx.request` (the same cookies and the same launch-level proxy) and stops with `cart_empty` when `cart_item_count` is 0 after the add.
  - `prepare` then finds the checkout URL the way a shopper would (spec §4.3 step 4), because localized stores use translated slugs (`finalizar-compra`, `kasse`, …):
    1. The cart URL is `wc_add_to_cart_params.cart_url` in the add-to-cart response's HTML, else a link with class `wc-forward`, else `<root>cart/`.
    2. GET the cart page and take the href of `a.checkout-button` (classic) or `a.wc-block-cart__submit-button` (block).
    3. Fall back to the survey's `checkout_url` (phase 1), else `<root>checkout/`.

    Every candidate must be on the store's site and pass `host_allowed`. Link extraction uses bounded regexes over the first 2 000 000 characters, like `page_picker`.
  - **When `prepare` returns False,** `_scan_in_context` doesn't navigate. It closes the context and returns a `ScanResult` whose `final_url` is the root, with `metadata["checkout"]` holding the record (`stopped` set) and `metadata["checkout_prepare_only"] = True`. The site engine reports it as state `"stopped"` (Task 9).
  - The browser tests in this task and in Task 8 set `BROWSER_CHANNEL=chromium` through `monkeypatch.setenv`, so `browser_session()` launches full Chromium, and skip when it can't launch. One extra test runs `test_guard_holds_order_endpoint_never_reached` in the default build (chrome-headless-shell) to show the gate still confirms there.
  - `exercise` first classifies the landing:
    - `challenge.looks_like_challenge` gives `challenge`;
    - a landing path ending in `my-account/` or a page with `form.woocommerce-form-login` gives `login`;
    - a body class of `coming-soon`, or "Coming soon" / "Maintenance" in the title, gives `not_open`;
    - neither checkout markup present gives `no_checkout`.
  - All DOM work goes through Playwright locators (the utility world) or `checkout_snapshot`-style isolated worlds, never the page's main world, so the eval-capture seal stays valid.
  - Check `time.monotonic() >= deadline` before each step and stop with `deadline`.
- [ ] **Step 4: Run the tests to check they pass.** Expected: PASS, or SKIPPED without Chromium.
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/checkout_check.py src/scanner/engine.py tests/_support.py tests/test_checkout_check.py
git commit -m "Checkout driver: pick a product, add it to the cart once, load and recognise the checkout"
```

### Task 8: The checkout driver: methods, form, guard and click

**Files:**
- Modify: `src/scanner/checkout_check.py`
- Modify: `tests/_support.py` (skimmer variants on the `checkout_server`, switched by a `skim=` query on the checkout URL)
- Test: `tests/test_checkout_check.py`

**Interfaces:**
- Consumes: Task 7's driver, `checkout_snapshot` and `place_order_cover` (Task 5), and `CheckoutGate.arm` / `confirmed` / `failed_after_arm`.
- Produces, as new `record` keys:
  - `snapshots`: `[{"after": "load" | <method> | "click", "card_inputs": int, "provider_frames": [...]}]`
  - `cover`: the `place_order_cover` result
  - `guard`: `{"confirmed": bool, "blocked_after_arm": int}`
  - `not_clicked`: None, or `"guard"` ("Place Order wasn't clicked: the order guard isn't available"), `"no_button"` or `"disabled"`
  - `no_submit`: bool ("Place Order didn't submit")
  - `card_typed`: bool. False when the page had no card input of its own, as on a WooPayments or Stripe store whose card form is only the provider's iframe.

- [ ] **Step 1: Write the failing tests.**
```python
def test_guard_holds_order_endpoint_never_reached(checkout_server):  # classic and block, both
    # run to the end: record["clicked"] is True, record["order_request_failed"] is True
    assert checkout_server.order_hits() == {}   # zero requests of ANY method at the order endpoints
def test_counterfeit_form_after_method_overlay_and_post(checkout_server):
    # skim=fakeform: a script from localhost inserts card inputs after the test method is chosen,
    # hides the provider-shaped iframe, covers #place_order, and POSTs the card to localhost/collect
    # -> checkout_requests hits contain class "other", encoding "plain"; record["cover"]["covered"]
    # -> a snapshot after the method shows card_inputs > 0 and a provider frame not visible
def test_blur_send_before_arming_is_still_seen(checkout_server): ...  # skim=blur: phase "before" hit
def test_xor_send_only_card_read_fires(checkout_server): ...  # skim=xor: no card hit; card_reads has an unknown read
def test_send_to_store_admin_ajax_is_store_other(checkout_server): ...  # skim=self
def test_clean_checkout_with_gtm_and_klaviyo_shaped_scripts(checkout_server): ...  # no hits, no unknown reads, no cover
def test_terms_box_is_ticked_before_click(checkout_server): ...  # flavour with required #terms
def test_disabled_button_reports_no_submit(checkout_server): ...
def test_totals_update_put_override_is_not_an_order(checkout_server): ...
    # block flavour where the method change sends POST /wc/store/v1/checkout + X-HTTP-Method-Override: PUT after arming,
    # and Place Order sends nothing -> order_request_failed False, no_submit True
def test_provider_iframe_only_types_no_card(checkout_server): ...
    # flavour "provider": the only card fields are inside a localhost iframe (a provider-shaped frame)
    # -> record["card_typed"] is False, nothing typed into the frame, still clicked with the order blocked
def test_payment_list_rerendered_methods_tried_once_each(checkout_server): ...  # classic re-renders on update_order_review; at most 5, no repeats
def test_unconfirmed_gate_never_clicks(checkout_server, monkeypatch):
    # CheckoutGate.confirmed forced False -> record["not_clicked"] == "guard", record["clicked"] is False,
    # and the order endpoint saw no request
```
- [ ] **Step 2: Run the tests to check they fail.** Expected: FAIL (the driver stops after `checkout`).
- [ ] **Step 3: Implement `exercise`.** The order follows the spec.
  1. `snapshot("load")`.
  2. For each method (at most 5, re-queried each time, skipping values already tried): `locator.check()`, wait for the page to settle (network idle up to 3 s), then `snapshot(<value>)`. Mark `method_from` (the tracer's record count) before the first selection.
  3. Select the card-taking method: the one whose snapshot showed card inputs, else one whose box holds a provider frame, else the first.
  4. Fill each visible, empty input whose id ends in `-<field>` or `_<field>` (prefix `billing` or `shipping`) for `first_name`, `last_name`, `address_1`, `city`, `postcode`, `phone`, plus `#billing_email` / `#email`. Use `locator.fill`, then `press("Tab")` so `blur` and `change` fire.
  5. Fill the card inputs in the top document only:
     - a `cc-number` field gets the number;
     - a `cc-exp` field gets `12 / 34`;
     - `cc-exp-month` gets `12`, `cc-exp-year` gets `2034`;
     - `cc-csc` and CVC names get `123`.
  6. Tick `#terms` or `.wc-block-checkout__terms input[type=checkbox]` when present.
  7. If `not gate.confirmed`, set `not_clicked = "guard"` and stop.
  8. `gate.arm()`, then `place_order_cover`, then `page.mouse.click(*point)`, then `asyncio.sleep(5)`.
  9. `order_request_failed` is true when `gate.failed_after_arm` holds a POST to an order route (Global Constraints) whose `method_override` is None. A POST overridden to `PUT` is the block checkout's totals update, not an order. If no order request was failed, `no_submit = True`.
  10. `snapshot("click")`.

  After `exercise`, while the context and the script bodies still exist, the engine stores:
  - `metadata["checkout_requests"]` (Task 7);
  - `metadata["card_reads"] = summarize_reads(...)`;
  - `metadata["checkout_scripts"], metadata["checkout_scripts_more"] = script_list(...)` (Task 6). The script hashes can only be taken here, because bodies never reach the metadata.
- [ ] **Step 4: Run the tests to check they pass.** `python3 -m pytest tests/test_checkout_check.py -v`. Expected: PASS, or SKIPPED without full Chromium.
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/checkout_check.py tests/_support.py tests/test_checkout_check.py
git commit -m "Checkout driver: try methods, fill test details, arm the guard, click Place Order"
```

### Task 9: Run it from the site survey; findings and the Checkout section

**Files:**
- Modify: `src/scanner/site_engine.py`
- Modify: `src/scanner/site_findings.py`
- Modify: `src/scanner/site_report.py`
- Test: `tests/test_site_engine.py`, `tests/test_site_findings.py`, `tests/test_site_report.py`

**Interfaces:**
- Consumes: Tasks 3, 6, 7 and 8 (`metadata["checkout"]`, `checkout_requests`, `card_reads`, `card_inputs`, `checkout_scripts`, `checkout_scripts_more`). The report runs `compare(scripts, None)` and `order`; the worker re-runs `compare` against the previous run (Task 10).
- Produces:
  - `SiteScanner.scan(homepage_url: str, checkout: bool = False, checkout_card: str = TEST_CARDS[0]) -> SiteOutcome`.
  - The run is a `Load` with `profile="checkout"` and its own `page_index`, placed just before the 404 probe so the probe stays the highest index. Its `page_url` is the checkout URL it loaded.
  - New finding kinds and messages in `MESSAGES`:
    - `"card_exfil"`: "The test card number was sent to another website". Compromised.
    - `"card_exfil_self"`: "The test card number was sent to an unexpected address on your own site". Suspicious.
    - `"card_read"`: "Code from outside your site reads the card number typed at checkout". Suspicious.
    - `"place_order_covered"`: "Something covers the Place Order button". Suspicious.
    - `"card_inputs_after_method"`: "Card fields appear once a payment method is chosen, while the payment provider's own form is hidden". Suspicious.

    All are located at the checkout page, with `origin: "rendered"`, keyed `(kind, page)`. `card_exfil` and `card_exfil_self` details carry `host`, `url`, `method`, `phase` and `encoding`, with the masked snippet.
  - `report["checkout"]`, or None when not requested:
    - `{"requested": true, "state": "ran" | "stopped" | "skipped" | "not_finished" | "not_woocommerce"}`. `stopped` means the run started but stopped before the click for a `STOP_REASONS` reason;
    - `reason`: the `STOP_REASONS` text, or the version-skip text from Global Constraints;
    - `version`: the `woocommerce_version` dict;
    - `record`: Task 7 and 8's record without `snapshots`;
    - `scripts`: the `compare`d, `order`ed list;
    - `scripts_more`;
    - `changes`: the `compare` summary, filled in by the worker, Task 10;
    - `compared_with`: a job id or None;
    - `conditions`: `{"visitor": "default", "method": str, "card_typed": bool, "card_last4": str | None, "clicked": bool}`. `card_last4` is None when no card was typed;
    - `blocked_requests`: int.
  - `_checked()` and `site_verdict()` leave the `profile == "checkout"` load out of the page list and out of every "not checked" count. A run that didn't finish never changes the verdict on its own.

- [ ] **Step 1: Write the failing tests.**
  - `test_site_engine.py` (fake engine):
    - `test_checkout_run_only_when_requested`
    - `test_checkout_run_skipped_old_version_never_touches_cart` (the fake engine's `_scan_in_context` must not be called with a driver)
    - `test_checkout_run_starts_after_homepage_with_90s_deadline`
    - `test_checkout_run_budget_cut_reports_not_finished_and_verdict_unchanged` (Review Focus 4)
  - `test_site_findings.py`: one test per new kind, built from hand-made metadata, checking message, severity and location. Also `test_provider_and_store_checkout_hits_make_no_finding`, and `test_phase1_signals_on_the_checkout_run_flow_through` (a `card_inputs` insertion on the run's load gives the existing `card_inputs` finding).
  - `test_site_report.py`:
    - `test_checkout_section_states`
    - `test_checkout_load_not_listed_as_a_page`
    - `test_unfinished_checkout_never_downgrades_clean`
    - `test_compromised_card_exfil_makes_site_compromised`
- [ ] **Step 2: Run the tests to check they fail.** `python3 -m pytest tests/test_site_engine.py tests/test_site_findings.py tests/test_site_report.py -v`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.**
  - In `scan()`, after stage 1, when `checkout` is set:
    - read `woocommerce` and `woocommerce_version` from the default homepage load;
    - gate on `version_allows_checkout`;
    - start the run as one job in `_run`'s pool alongside stage 2, holding one semaphore slot, with `deadline = min(site_deadline, start + 90)` handed to the driver;
    - the root and checkout URL come from Task 6 of phase 1 (`checkout_url`).
  - Add a `_checkout_signals(c, load, site_host)` collector to `build_blocks_and_overflow`. It runs only for the checkout load and reads `checkout_requests`, `card_reads` (reads with owner `unknown` and `verified` not false), `checkout["cover"]` and `checkout["snapshots"]`.
  - The `card_inputs_after_method` rule: a snapshot after a method has more card inputs than the load snapshot and than the served HTML had, while a provider frame in that snapshot is not visible.
  - Mark `finding: true` on script entries whose URL is a finding's location or `loaded_by`.
- [ ] **Step 4: Run the tests to check they pass.** Then run the whole suite: `python3 -m pytest -q`. Expected: everything passes (the browser tests skip without Chromium).
- [ ] **Step 5: Commit.**
```bash
git add src/scanner/site_engine.py src/scanner/site_findings.py src/scanner/site_report.py tests/test_site_engine.py tests/test_site_findings.py tests/test_site_report.py
git commit -m "Run the checkout test run from the site survey; checkout findings and report section"
```

### Task 10: Database, API and worker

**Files:**
- Create: `alembic/versions/0003_site_host.py`
- Modify: `src/database/models.py` (`ScanJob.site_host = Column(String, nullable=True, index=True)`)
- Modify: `src/api/main.py`
- Modify: `src/workers/celery_app.py`
- Test: `tests/test_api.py`

**Interfaces:**
- Consumes: `SiteScanner.scan(..., checkout=...)` and `checkout_scripts.compare` / `order`.
- Produces:
  - `SiteScanRequest.checkout: bool = False`.
  - `_create_and_dispatch_site(homepage: str, checkout: bool = False)` sets `site_host` to the normalised entered host and calls `run_site_scan_worker.delay(job_id, homepage, checkout=checkout)`.
  - `run_site_scan_worker(job_id, homepage_url, checkout: bool = False)` does the following:
    - picks the card with `pick_test_card(job_id)` and passes it as `SiteScanner(engine).scan(homepage_url, checkout=checkout, checkout_card=card)`;
    - after the scan, sets `job.site_host = report["site"]`;
    - when `report["checkout"]["state"] == "ran"`, finds the newest completed `kind == "site"` job with the same `site_host`, another id and a result whose `metadata_json["site"]["checkout"]["scripts"]` exists (looking at up to 20 jobs, newest first);
    - fills in `scripts`, `changes` and `compared_with` with `compare` and `order`.
  - `serialize_result()` already passes `site` through. Check that `checkout` survives it.

- [ ] **Step 1: Write the failing tests** in `tests/test_api.py`:
  - `test_site_scan_checkout_defaults_false_and_is_passed_through` (a mocked `delay` gets `checkout=False`, then `True`);
  - `test_site_scan_sets_site_host`;
  - `test_old_queued_site_message_without_checkout_still_runs` (call the task with two positional args);
  - `test_worker_compares_with_previous_checkout_run_of_same_host` (fake engine; two runs; the second marks a new script);
  - `test_first_checkout_run_has_no_comparison`;
  - `test_previous_lookup_ignores_other_hosts_and_failed_jobs`.
- [ ] **Step 2: Run the tests to check they fail.** `python3 -m pytest tests/test_api.py -k "checkout or site_host" -v`. Expected: FAIL.
- [ ] **Step 3: Implement.** The migration follows `0002`'s style: `ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS site_host VARCHAR` plus `CREATE INDEX IF NOT EXISTS ix_scan_jobs_site_host ON scan_jobs (site_host)`, and a downgrade that drops both.
- [ ] **Step 4: Run the tests to check they pass,** then run `python3 -m pytest -q`. Expected: PASS.
- [ ] **Step 5: Commit.**
```bash
git add alembic/versions/0003_site_host.py src/database/models.py src/api/main.py src/workers/celery_app.py tests/test_api.py
git commit -m "Checkout flag on /site-scan, site_host column, compare with the previous checkout run"
```

### Task 11: Dashboard

**Files:**
- Modify: `frontend/src/lib/api.ts` (the `checkout` report types and the `checkout` request field)
- Modify: `frontend/src/components/ScanForm.tsx` (a checkbox, shown only for Site survey)
- Modify: `frontend/src/components/SiteReport.tsx` (a Checkout section after the finding blocks, before External scripts; the label for the `checkout` visitor)
- Optionally create: `frontend/src/components/CheckoutSection.tsx`, if `SiteReport.tsx` would grow past ~150 more lines

**Interfaces:**
- Consumes: `report.checkout` (Task 9) and `report.checkout.changes` / `compared_with` (Task 10).

- [ ] **Step 1: Add the types and the form field.**
  - The checkbox label is "Also run a checkout test". The help text under it is "Adds a product to the cart and fills in the checkout with test details. Place Order is clicked with the order blocked; no order is placed."
  - Send `checkout: true` only when ticked.
- [ ] **Step 2: Build the section.**
  1. **What the check did**: a short list of the steps reached, each with a result. A step that didn't happen shows its reason.
  2. **The honest line**: with no checkout finding, "No card theft was seen under these conditions." followed by the conditions: desktop visitor, payment method, the test card (or, when `card_typed` is false, "No test card was entered: the card form belongs to the payment provider"), and whether Place Order was clicked with the order blocked. Never "clean".
  3. **Checkout scripts**: "Other websites" first, then "Your site". Show the new, changed (with ver from → to) and gone markers, and "Compared with the check of <date>". On a first run, show "This is the first checkout check for this site; the next one will show what changed."
  4. **Skipped, not WooCommerce, or didn't finish**: one line saying so and why.

  Use the design tokens and type scale from CLAUDE.md "Frontend design". No new colours. Marker words carry the meaning; colour is never alone.
- [ ] **Step 3: Build.** `cd frontend && npm run build`. Expected: `tsc` and `vite build` succeed.
- [ ] **Step 4: Check it in the browser.** Start the stack, run a site survey with the checkbox against the testbed (Task 12), and screenshot the section. The visual check can also happen in Task 12.
- [ ] **Step 5: Commit.**
```bash
git add frontend/src
git commit -m "Dashboard: checkout test run option and Checkout section"
```

### Task 12: Testbed skimmer variants, live verification, docs. Then stop.

**Files:**
- Modify:
  - `tools/woo-testbed/mu-plugins/test-skimmer.php` (variants: `blur`, the current send on blur to `127.0.0.1:8199/collect`; `fakeform`, a counterfeit card form after method selection plus an overlay; `xor`; `self`, posting to `/wp-admin/admin-ajax.php`)
  - `tools/woo-testbed/toggle.sh` (`skimmer blur|fakeform|xor|self|off`)
  - `tools/woo-testbed/README.md`
- Create:
  - `tools/woo-testbed/check_checkout_run.py`: runs `SiteScanner(...).scan(store, checkout=True)` with a loopback-allowing `host_allowed`, prints the Checkout section and findings, then queries WooCommerce for orders: `wp wc shop_order list --status=any` and `--status=checkout-draft`, through the compose project's wp-cli.
  - `docs/checkout-check-live.md`: results, plus the WooPayments checklist.
- Modify: `CLAUDE.md` (a "Checkout test run" subsection under "Site survey"; the modules table; Tests) and `README.md` (the option).

- [ ] **Step 1: Bring up a fresh testbed.** `cd tools/woo-testbed && ./setup.sh`. The project is `mandacaru-woo-testbed`; the phase-1 `pnakotic-woo-testbed_*` volumes are not reused. Confirm WooCommerce ≥ 10.8.0 with `wp plugin get woocommerce --field=version`.
- [ ] **Step 2: Run the matrix.** For each `checkout block|classic` × `skimmer off|blur|fakeform|xor|self`, run `python3 check_checkout_run.py`, in full Chromium (`BROWSER_CHANNEL=chromium`) and in Chrome when installed. Expected:
  - off: no checkout finding;
  - blur and fakeform: `card_exfil` (Compromised);
  - xor: `card_read` only;
  - self: `card_exfil_self`;
  - every run: Place Order clicked, the order request failed, and **no new order of any status and no change to an existing order**.
- [ ] **Step 3: Write `docs/checkout-check-live.md`** with the matrix results, the browser versions, and the WooPayments checklist from spec §6:
  - the guard holds with WooPayments' card iframe on the page;
  - no order appears in the store's admin;
  - nothing is typed into the provider's frame;
  - WooPayments' scripts and requests are labelled as a payment provider and raise no finding;
  - a skimmer fixture on that store only with the user's go-ahead;
  - where the hosted store's WooCommerce version can be read. Hosted stores may serve WooCommerce's assets from `c0.wp.com/p/woocommerce/<version>/` or as concatenated URLs without `ver=`. If the version can't be read there, record it and propose `c0.wp.com/p/woocommerce/<version>/` as a third reading source. Otherwise most fleet stores would be skipped as "no version".
- [ ] **Step 4: Update `CLAUDE.md` and `README.md`,** then run the full suite: `python3 -m pytest -q` and `cd frontend && npm run build`. Expected: green.
- [ ] **Step 5: Commit.**
```bash
git add tools/woo-testbed docs/checkout-check-live.md CLAUDE.md README.md
git commit -m "Testbed skimmer variants, live checkout-run verification, docs"
```
- [ ] **Step 6: Stop.** Bring the live results to the user and ask for the WooPayments test-mode store, to run the checklist on it, before the branch is called done.

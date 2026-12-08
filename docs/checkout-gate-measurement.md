# Checkout gate: measurement and decision

Date: 2026-12-03. The figures come from three logs in `tools/woo-testbed/spike/out/` (git-ignored):

- `gate_options-run2.log` (started 09:20): the committed script, and the run the figures below
  quote.
- `gate_options-run1.log` (07:31): an earlier run of the same modes. It agrees with run2 row for row,
  except where noted.
- `gate_options-rawhold.log`: the check made without Playwright.
This is Phase 2, Task 1: which mechanism the order guard ("gate") of the checkout test run can be
built on in the builds Mandacaru ships. Task 2 builds `CheckoutGate` on the decision below.

**Builds.** Both builds were run with Playwright 1.60 (Python 3.9) on macOS, not in the Linux Docker
image.

- Full Chromium 148.0.7778.96 (`channel="chromium"`, the arm64 image's build).
- Google Chrome 158.0.8127.91 (`channel="chrome"`, the amd64 image's build). It was already
  installed.

chrome-headless-shell was not used, because it keeps cross-site iframes in process (spike Q5). Every
run checked that the cross-site iframe really was out of process: `Target.getTargets` listed an
`iframe` target for both contexts.

**Script.** `tools/woo-testbed/spike/gate_options.py`. It needs no WooCommerce testbed. Run it with
`python3 gate_options.py run1 [reps]`, and `python3 gate_options.py rawhold` for the one check made
without Playwright. It starts one local server on `127.0.0.1:<port>`, HTTP/1.1 keep-alive, under two
names:

- **The top page** (the "store"): `http://localhost:<port>/top.html`.
- **The senders:** `http://127.0.0.1:<port>/…`, a different site, so its frames run out of process.

The server's request log is the ground truth. Every sender is labelled `?from=<label>&ctx=<g|u>`.
Context `g` is guarded. Context `u` is a second, unguarded context in the same browser that loads the
same page at the same time.

**Timeline of a run.**

1. Both pages load. Each page adds the 127.0.0.1 iframe and a same-site (localhost) iframe.
2. Start-up senders fire, along with a WebSocket control (`ws-pre`).
3. The gate is **armed**.
4. "go": every other sender fires. That includes a *late* 127.0.0.1 iframe created after arming,
   with its own worker and SharedWorker, and a SharedWorker from a `blob:` URL created after arming.

**Verdicts.**

- `passed`: the server got the request before arming.
- `blocked`: the request never reached the server, and the gate saw it.
- `LEAKED`: the server got the request after arming.
- `UNSEEN`: the server got a request the gate never saw. It is a coverage hole even when it happened
  before arming.
- `not sent?`: neither the server nor the gate saw the request.
- `arrived` / `MISSING`: used for the GET controls, which the gate lets through.

## Results

The two builds gave **identical** tables (summary of `run2`, one run per mode per build; run1 was the
same, except that `iframe-worker-get` under NF+WSP was `MISSING` in both builds in run1 and arrived
on Chromium in run2, see WebSockets):

```
sender (context g)          R              PB             NF             NF+WSB         NF+WSP         BF             NF+BF+WSP      HOLD
iframe-startup              passed         passed UNSEEN  passed         passed         passed         passed         passed         passed
iframe-worker-startup       passed         passed UNSEEN  passed         passed         passed         passed         passed         passed
shared-startup              passed UNSEEN  passed UNSEEN  passed         passed         passed         passed         passed         passed UNSEEN
main-fetch                  blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
main-beacon                 blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
main-blob-worker-startup    blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
main-blob-worker            blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
iframe-fetch                blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
iframe-beacon               blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
iframe-form                 blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
iframe-worker               blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
shared-worker               LEAKED UNSEEN  LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        LEAKED UNSEEN
late-iframe-startup         blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
late-iframe-worker-startup  blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
late-shared-startup         LEAKED UNSEEN  LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        LEAKED UNSEEN
blob-shared-startup         LEAKED UNSEEN  LEAKED UNSEEN  LEAKED UNSEEN  LEAKED UNSEEN  LEAKED UNSEEN  blocked        blocked        LEAKED UNSEEN
samesite-iframe-fetch       blocked        LEAKED UNSEEN  blocked        blocked        blocked        blocked        blocked        blocked
ws-pre (control)            passed         passed         passed         passed         passed         passed         passed         passed
ws-main                     LEAKED         LEAKED         LEAKED         LEAKED         blocked        LEAKED         blocked        LEAKED
ws-iframe                   LEAKED         LEAKED         LEAKED         LEAKED         blocked        LEAKED         blocked        LEAKED
ws-iframe-worker            LEAKED         LEAKED         LEAKED         LEAKED         blocked        LEAKED         blocked        LEAKED
ws-shared                   LEAKED         LEAKED         LEAKED         LEAKED         blocked        LEAKED         blocked        LEAKED
iframe-get (GET control)    arrived        arrived        arrived        arrived        arrived        arrived        arrived        arrived
iframe-worker-get (GET)     arrived        arrived        arrived        arrived        MISSING*       arrived        arrived        arrived
context u arrived           22/22          22/22          22/22          22/22          22/22          21/22          22/22          22/22
gate confirmed              -              -              False          False          False          -              True           False
```

`*` In run2 `iframe-worker-get` was `MISSING` in Chrome and arrived in Chromium.

**The modes.**

| Mode | What it is |
|------|------------|
| `R` | Playwright `context.route("**/*")`, aborting non-GET requests once armed. |
| `PB` | `Target.setAutoAttach` flatten:true on Playwright's browser CDP session, with a filter. |
| `NF` | Non-flattened sessions (below). |
| `+WSB` | Adds `Network.setBlockedURLs`. |
| `+WSP` | Puts the guarded context behind its own `EgressProxy` (per-context proxy), which refuses every new connection once armed. |
| `BF` | Fetch on the browser session alone. |
| `NF+BF+WSP` | The combination this doc decides on. |
| `HOLD` | NF with every resume delayed by 1 s, which tests whether a pause really holds. |

**The winning mode, repeated** (`NF+BF+WSP`):

| Run | Chromium 148 | Chrome 158 |
|-----|--------------|------------|
| 5 × spike launch (engine `CHROMIUM_ARGS`, no proxy) | every sender `blocked` ×5; context u 22/22 ×5; confirmed ×5 | the same in run2. In run1, in 1 of 5 runs the three `late-*` were `not sent?` (see WebSockets) |
| 3 × the engine's real `launch_options(proxy_port)` (SOCKS `EgressProxy` on, allowing localhost and 127.0.0.1) | every sender `blocked` ×3; context u 22/22 ×3; confirmed ×3 | the same |

No run leaked, and no guarded target was ever unproven (`unproven targets: []` in all 16 repeats of
run2, and in all 16 of run1).

Under the engine launch, the launch proxy saw 30 to 33 connections per run, among them `localhost`,
`127.0.0.1` and Chrome's own background hosts (`accounts.google.com`, `clients2.google.com`, …,
which its policy blocked). So the proxy really was in the path. The per-context proxy saw
`localhost` and `127.0.0.1` too, so the guarded context's traffic went through *its* proxy rather
than the launch one.

### What each mode showed

- **R (`context.route`).** Playwright routes out-of-process iframes, their dedicated workers, beacons
  and the form submit, all `blocked`. It never sees SharedWorker requests: `shared-worker`,
  `late-shared-startup` and `blob-shared-startup` LEAKED in both builds. It never sees WebSockets
  either. It has no per-target state, so it can't prove coverage (test 3) even where it blocks.
  **Fails tests 1 and 3.**

- **PB (browser CDP session, `flatten: true`, filter `[page, iframe, shared_worker]`).** The command
  is accepted. Python receives `Target.attachedToTarget` for `page` and `shared_worker` targets,
  all `waitingForDebugger: true`. No `iframe` target is reported at browser level; iframes are a
  page's children.

  **The children can't be addressed from Python Playwright.** `CDPSession.send(method, params)`
  takes no `sessionId`. `Target.sendMessageToTarget` with a flattened sessionId is refused: "When
  using flat protocol, messages are routed to the target via the sessionId attribute." The only
  call that takes a sessionId is `Target.detachFromTarget`, which releases the target. PB can pause
  a target but never send it `Fetch.enable`. **Not a gate on its own.** Its table is a no-gate
  baseline: everything LEAKED.

- **NF (`flatten: false`).** Page level works.
  - **Setup.** `ctx.new_cdp_session(page)` with `Target.setAutoAttach {autoAttach, waitForDebuggerOnStart, flatten: false}`.
  - **Driving children.** Children are driven with `Target.sendMessageToTarget`. Replies and
    events arrive as `Target.receivedMessageFromTarget` on the page session. A grandchild's
    messages arrive double-wrapped.
  - **Coverage.** This covers out-of-process iframes, their dedicated workers, late iframes and an
    in-process same-site iframe.
  - **Browser level fails.** At browser level `flatten: false` is refused: "Only flatten protocol is
    supported with browser level auto-attach".
  - **Shared workers.** NF reached shared workers this way:
    1. Flat auto-attach on the browser session learns of the target.
    2. A non-flat `Target.attachToTarget {targetId, flatten: false}` takes control of it.
    3. The worker's script GET, which pauses on its creating frame's session, is held until that
       `Fetch.enable` is confirmed.

    That covered URL SharedWorkers (`shared-worker` and `late-shared-startup` were `blocked`).
  - **The hole.** **`blob-shared-startup` LEAKED in both builds.** A `blob:` SharedWorker has no
    script fetch to hold. And see HOLD: the pause doesn't hold a worker. NF's proof table flags it
    `NOT PROVABLE`, so `gate confirmed = False`. **Fails test 1.**

- **HOLD: does `waitingForDebugger: true` hold?** Every target was resumed 1 s late, without the
  script hold. For each target, the script compares the first time its start-up request was seen
  (at the server, or paused on any gate session) with the moment we resumed it. An iframe's URL is
  empty when it attaches, so it is read from the child after the resume. Both builds gave the same
  result in run2:

  | Target | Start-up request first seen, relative to our resume |
  |--------|------------------------------------------------------|
  | `iframe` (the first and the late one) | **+0.01 s**: held until we resumed it |
  | `shared_worker` (URL, first and late; blob) | -0.99 to -1.00 s: ran at once |
  | dedicated `worker` (the iframe's, the late iframe's, the page's blob worker) | -1.00 s: ran at once |

  run1's HOLD read an iframe's URL at attach (empty) and couldn't judge iframes; the HOLD table
  rows (`iframe-startup` passed and seen on the iframe session, whose Fetch went on only after the
  delay; `late-iframe-startup` blocked) already pointed the same way.

  So a frame waits for *every* client that asked it to wait. A worker resumes as soon as *any*
  client resumes it, and Playwright does so at once. Its `CRBrowser._onAttachedToTarget` detaches
  every target type it doesn't model, `shared_worker` included, and its frame sessions resume
  workers.

  `rawhold` re-ran the SharedWorker case with no Playwright attached: a browser spawned directly
  with a throwaway profile and the mock keychain, driven by `spike_common.RawCDP`. There the
  SharedWorker **did** stay paused for the whole second in both builds (`server got []`), and its
  start-up POST arrived only after our `Runtime.runIfWaitingForDebugger`.

  **Consequence.** In a Playwright-driven browser, `waitingForDebugger: true` is proof for iframes
  only. Spike Q5's mode B blocked the SharedWorker's start-up POST because its raw `Fetch.enable`
  won a race, not because the worker was held.

- **BF (browser-level Fetch).** `Fetch.enable` on `browser.new_browser_cdp_session()` itself, a
  session Python *can* send to, intercepts every request of every target in the browser. That
  includes the `blob:` SharedWorker. The paused request's `frameId` is the `targetId` of the page,
  iframe or shared worker that sent it (dedicated workers carry their owning frame's).
  - **Alone, it can't be scoped.** A same-site, in-process iframe has no target of its own, so its
    requests can't be attributed to a context. Failing those requests (fail-closed) blocked context
    u's `samesite-iframe-fetch` (u: 21/22, test 2 fails). Letting them through would leak g's.
  - **No WebSockets.** **BF alone fails test 2 (or test 1).**

- **NF+BF+WSP (the decision).** NF for the page and every frame. BF only for requests whose
  `frameId` is a shared worker of the guarded context, with every other paused request continued at
  once. The per-context proxy for WebSockets.
  - **All 22 senders.** Every sender was `blocked`, `blob-shared-startup` and
    `samesite-iframe-fetch` included.
  - **Context u.** It got all its 22 POST and WebSocket senders, and its shared workers were
    released untouched (`Target.detachFromTarget`).
  - **Proof.** Every guarded target is proven (below).

- **WebSockets.** Fetch never sees a WebSocket.
  - **`Network.setBlockedURLs` doesn't stop one at all.** It was tried after `Network.enable` on the
    page, iframe and shared-worker sessions (NF+WSB). All four `ws-*` LEAKED, although every call
    returned ok.

    A direct check on one page session tried five forms. For each one, the WebSocket opened and the
    upgrade reached the server, in both builds:

    | Form passed | Its effect on a plain `fetch` on the same page |
    |-------------|------------------------------------------------|
    | `urls: ["ws://*", "wss://*"]` (the brief's) | none |
    | `urls: ["*"]` | blocked it |
    | `urls: ["*/ws?from*"]` | none |
    | `urlPatterns` `ws://*:*/*` | none |
    | `urlPatterns` `*://*:*/ws*` | none |
  - **The dedicated `EgressProxy` works.** The guarded context was created with
    `browser.new_context(proxy={"server": "socks5://127.0.0.1:<port>"})` behind its own proxy, which
    refuses every new connection once armed (WSP). It **blocked all four WebSockets** (page, iframe,
    the iframe's worker, SharedWorker) in every run, under both launches.

    It has side effects:
    - Anything that needs a *new* connection after arming fails. `iframe-worker-get` was `MISSING`
      whenever it couldn't reuse a pooled connection (3 of the 4 NF+WSP runs in run1 and run2).
      In one Chrome repeat of run1 the late iframe's document couldn't load (`late-*` `not sent?`).
      Fetch still sees and records such GETs before the proxy refuses them.
    - Requests on a connection opened before arming still go out. In NF+WSP the `blob:`
      SharedWorker's POST LEAKED over a pooled keep-alive connection. **The proxy is a WebSocket
      gate, not a backstop for POSTs.**
    - The context proxy also carries some of Chrome's own background requests (`www.google.com`).
    - A WebSocket opened *before* arming (`ws-pre`) stays open and can still send after arming.
      Neither mechanism closes it. This was not measured; it holds by design.

- **PIPE.** No second connection is possible.
  - **Playwright holds the only pipe.** Playwright's browser runs with `--remote-debugging-pipe`, and
    `ps` shows it as the only debugging flag. Its fds 3 and 4 are held by Playwright's driver.
  - **Pipe spawns.** We spawned a browser ourselves (throwaway profile, `--use-mock-keychain`,
    `--password-store=basic`; run1's spawns lacked the last flag, run2 has it and gave the same
    result) and asked `Browser.getVersion`:

    | Spawn | fds 3/4 | fds 5/6 |
    |-------|---------|---------|
    | One pipe on fds 3/4 | answered (Chrome/148.0.7778.96, Chrome/158.0.8127.91) | - |
    | Also `--remote-debugging-io-pipes=5,6` with a second pair on fds 5/6 | answered | **no answer in 8 s** (both builds) |

    The second-pipe flag is not honoured on macOS. A second CDP connection would need
    `--remote-debugging-port` (ruled out: open to every local process) or a browser we launch and
    proxy ourselves instead of `chromium.launch()`. It isn't needed.

## Decision

**Go: `NF+BF+WSP`.** It is the first mode that passes all three tests, in both builds, 9 runs each
(the comparison run and 5 repeats under the spike launch, 3 under the engine's launch):

1. **No sender LEAKED.** That covers the main frame (fetch, beacon, a blob worker), the cross-site
   iframe (start-up, fetch, beacon, form), its worker, the SharedWorker (URL and `blob:`), the late
   iframe, the same-site iframe and the four WebSockets.
2. **The second context was untouched.** It got 22/22 in every run, and its targets were released
   at once.
3. **The gate proved its own coverage** for every page, iframe and shared-worker target of the
   guarded context (`gate confirmed = True`, `unproven targets: []`).

It uses no second CDP connection, only Playwright's own CDP sessions. What was measured put the
WebSocket gate in a per-context proxy, which changes how the browser context is created. Under the
rulings below, Task 2 uses the browser's launch-level proxy instead, so **the `context_options()`
hook is optional**.

Two things to state plainly:

- **None of the brief's modes passes as specified.** NF on its own fails on the `blob:`
  SharedWorker. The winner adds a browser-level `Fetch.enable` on PB's session (the browser CDP
  session) for shared workers, and the per-context proxy for WebSockets.
- **For shared workers, test 3 is met by "interception predates the target",** not by "the target
  arrived paused". In a Playwright-driven browser a worker isn't held by `waitingForDebugger`
  (HOLD), so "arrived paused" can't be proven for any worker. Browser-wide Fetch is confirmed
  before the guarded context has a page, so it is in place before any of that context's shared
  workers exist. This reading is **accepted only with requirement 2 below**.
- **Interception alone doesn't prove that a request is judged.** A shared worker's request is
  judged only if the gate already knows the worker's `targetId` when the request pauses. That
  `targetId` comes from `Target.attachedToTarget`. If the paused request arrives first, the
  script's gate treats it as another context's, continues it without a record, and still reports
  `confirmed`.
  - **The script's proof row is true by construction.** It sets the shared-worker row's
    `fetch_before_resume` from "browser-wide Fetch is on" (`gate_options.py`, `_shared`, BF branch).
  - **What the runs show.** Every guarded shared worker's requests were seen on the browser
    session, and none reached the server after arming. So the attach event always came first.
  - **It is an assumption, not a proof.** That ordering is part of the coverage proof for shared
    workers. Requirement 2 turns it into something the gate checks for itself.

### Task 2 prerequisites (controller rulings)

These rulings came after the measurement. Task 2 builds from them, and the call list below follows
them.

1. **The checkout load runs in its own browser launch,** never in the survey's shared browser. No
   other context exists to protect.
   - **What this drops.** BF's scoping problem (BF mode) goes away, along with the cost to other
     contexts and the teardown question (both listed under "Not covered").
   - **What still stands.** The second-context results above stay as evidence that the mechanism
     touches nothing outside the guarded context.
2. **Fail closed on anything unattributed.** The browser-wide `Fetch.requestPaused` handler must
   attribute every paused request to a known guarded target:
   - the page's `targetId` (from `Target.getTargetInfo` on the page session);
   - every iframe or page `targetId` reported by the page-level auto-attach;
   - every shared-worker `targetId` reported by the browser-level auto-attach;
   - the frame ids of in-process frames inside those targets (see step 4 below).

   **After arming,** it must handle a request it can't attribute this way like this:
   - fail it with `Fetch.failRequest` (`BlockedByClient`) when its method isn't GET, HEAD or
     OPTIONS;
   - record it, and never continue it;
   - set `confirmed` to false.

   That includes a non-GET whose `frameId` is unknown when it pauses but resolves through
   `Target.getTargetInfo {targetId: frameId}` to a guarded target. That is a shared worker whose
   request beat its attach event, so the ordering assumption failed.

   **Before arming,** such a request is continued but recorded. It also sets `confirmed` to false
   when `Target.getTargetInfo` resolves it to a target, or when it is no target and not a known
   in-process frame.
3. **WebSockets go through the launch-level proxy.** This browser's own launch-level `EgressProxy`
   refuses them, with a refuse-all switch that Task 2 adds. A per-context proxy and the
   `context_options()` hook become optional.
   - **What was measured.** The per-context proxy (WSP) refusing every new connection was measured.
     The launch-level proxy was in the path in the engine runs, but its refuse-all switch was not
     measured. It refuses the same connections at the same point (a new SOCKS CONNECT), so the WSP
     results carry over, side effects included.
4. **`confirmed` requires that every iframe target arrived paused** (`waitingForDebugger: true` on
   its `Target.attachedToTarget`), as well as its `Fetch.enable` reply coming before our resume.
   - **The script omits this.** Its `confirmed()` checks only `fetch_before_resume`. Every iframe in
     every run did arrive with `waiting=True`, but Task 2 must check it.

### Exact CDP calls for Task 2

All of these go through Playwright's own CDP sessions. Python can't use flattened child sessions.

**1. Browser level, before the guarded context's first page exists.**

1. `bs = await browser.new_browser_cdp_session()`.
2. `bs.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})`.
   - This is browser-wide: every request of every context pauses on `bs`.
   - On `Fetch.requestPaused`, if `frameId` is a known guarded shared worker's `targetId`, apply
     the policy: record it; once armed, send `Fetch.failRequest {requestId, errorReason:
     "BlockedByClient"}` for any method other than GET/HEAD/OPTIONS.
   - If `frameId` is a known guarded page, iframe or in-process frame, send
     `Fetch.continueRequest {requestId}`. That request is judged on its own session (steps 3 and 4).
   - **Anything else is unattributed.** Handle it as prerequisite 2 requires: once armed, fail it
     (non-safe methods), record it, never continue it, and set `confirmed` to false.
3. `bs.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True, "filter": [{"type": "shared_worker"}]})`.
   - This is for discovery only. `flatten: False` is refused at browser level.
   - On `Target.attachedToTarget`: record `targetInfo.targetId` → `targetInfo.browserContextId`, then
     `bs.send("Target.detachFromTarget", {"sessionId": ev["sessionId"]})`. That releases the target.
     The target isn't held anyway (HOLD).
   - **The ordering assumption.** In every run the attach event reached `bs` before the worker's
     first request did. This ordering is part of the shared-worker coverage proof. **Required:**
     resolve an unknown `frameId` with `Target.getTargetInfo {targetId: frameId}` for the record,
     and apply prerequisite 2 to it. It is not a reason to continue the request.
   - Measured in BF mode (run2, both builds), the lookup behaves as needed. For a guarded shared
     worker's id it returns `shared_worker` with the guarded context's `browserContextId`. For the
     same-site iframe's frameId it is refused with "No target with given id found", for context g
     and for context u alike. It was not exercised inside the gate itself, where no unknown
     shared-worker frameId ever turned up.

**2. The WebSocket gate: the launch-level `EgressProxy` of the checkout's own browser**
(prerequisite 3). A per-context proxy through `context_options()` is optional.

- **The policy until armed.** Until arming the proxy applies the scan's normal policy.
- **After arming** it refuses every new connection.
- **How to add the switch.** Don't do it by wrapping `host_allowed`: `EgressProxy` takes the pinned,
  anti-rebinding path only when `host_allowed is host_is_public`, so any wrapper would silently fall
  back to re-resolving. Add an explicit refuse-all flag to `EgressProxy`, checked before the policy.
  That is a `src/` change for Task 2.

**3. The page, right after `ctx.new_page()` and before the first `goto`** (it is `about:blank`).

1. `cdp = await ctx.new_cdp_session(page)`.
2. `cdp.send("Target.getTargetInfo")`: its `targetInfo.browserContextId` is the guarded context's id.
3. `cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})`.
4. `cdp.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": False})`.

**4. Every `Target.attachedToTarget` on `cdp`,** and recursively on each child, where it arrives
inside `Target.receivedMessageFromTarget`. Drive the child with
`Target.sendMessageToTarget {sessionId, message: json.dumps({id, method, params})}` on its parent.
Its replies and events come back as `Target.receivedMessageFromTarget {sessionId, message}` on the
parent; keep one id counter and one table of pending futures per child.

- **`iframe`** (and `page`):
  1. `Fetch.enable` (same patterns), and await the reply.
  2. `Target.setAutoAttach {autoAttach: true, waitForDebuggerOnStart: true, flatten: false}`.
  3. Then `Runtime.runIfWaitingForDebugger`.

  Register the child's own `Target.attachedToTarget` handler before its `setAutoAttach`.
- **`worker`** (dedicated): `Runtime.runIfWaitingForDebugger` only. It has no Fetch domain; its
  requests pause on its frame's session.
- **Every `Fetch.requestPaused`:** record it; once armed, fail it if its method isn't
  GET/HEAD/OPTIONS (`Fetch.failRequest`, `BlockedByClient`); else `Fetch.continueRequest`.
- **Known frames for prerequisite 2.** The browser-wide handler must know the id of every in-process
  frame of the guarded page and iframes, or it will fail an ordinary same-site iframe's request as
  unattributed and clear `confirmed`. In BF mode such a frame's `frameId` was no target
  (`samesite-iframe-fetch`). To learn those ids, use `Page.enable` on each page and iframe session
  and track `Page.frameAttached`, or call `Page.getFrameTree`. **Not measured.**

**5. Arming** flips the policy from record to fail, and sets the proxy's refuse-all flag.

### What "confirmed" means (spec §4.5)

`confirmed` is true only when all of these hold. Any setup error, a guarded target that doesn't
fit, a shared worker whose context can't be read, or any unattributed request (prerequisite 2)
makes it false, and the run doesn't click.

- **The page.** `Fetch.enable` on the page session was confirmed on `about:blank`, before the first
  navigation.
- **Every `iframe`.** The target arrived with `waitingForDebugger: true` (required, prerequisite 4;
  the script didn't check it), and its `Fetch.enable` reply came before our
  `Runtime.runIfWaitingForDebugger`. HOLD shows that the frame really waits
  for our resume even though Playwright resumes it too.
- **Every dedicated `worker`.** Its owning frame is confirmed. Its requests pause there; it has no
  Fetch domain of its own.
- **Every `shared_worker` of the guarded context.** All of these hold:
  - its `browserContextId` is the guarded context's;
  - the browser-level `Fetch.enable` was confirmed before the guarded page was created, so before
    the worker existed;
  - no request was ever unattributed (prerequisite 2). This is what shows that each of the
    worker's requests was attributed, and so judged. Without it, the first two hold by
    construction.

  `waitingForDebugger` is *not* evidence for a worker (HOLD).
- **WebSockets.** The browser was launched behind the gate's `EgressProxy`, whose refuse-all switch
  is set at arming (prerequisite 3).
- **No unattributed request.** Not one, at any time (prerequisite 2).

### Not covered by this measurement

Task 2 should know these were not measured:

- **Platform.** Only macOS builds were run, not the Linux Docker images. (Later, 2026-12-07: the gate and driver tests passed, 94 of 94 with no skips, inside the arm64 worker image with full Chromium 156; the amd64 image with Chrome stable 158.0.8127.107, run under emulation and with the tests pointed at `channel="chrome"`, passed 95 with 1 skip, the default-build test. See `docs/checkout-check-live.md`.)
- **Frames and workers.** Not tested: an iframe nested inside a cross-site iframe (the recursion
  handles it in code), workers started by a SharedWorker, or a SharedWorker started inside a
  same-site iframe.
- **HTTP cache.** A SharedWorker whose script is served from the HTTP cache. The script uses
  `Cache-Control: no-store`. BF doesn't depend on the script fetch, so this matters only for the
  dropped NF shared-worker path.
- **Real sites.** No real payment-provider frames, and no WebSockets over HTTP/2. Chromium can run
  WebSockets over an existing HTTP/2 connection (RFC 8441), which the proxy would not see as a new
  connection. The test server was HTTP/1.1.
- **Timing.** The cost of browser-wide Fetch for other contexts, about one Python round trip per
  request while a checkout run is active, was not timed. Prerequisite 1 makes this moot.
- **Only one page is covered.** The gate proves one page. A second page-type target in the guarded
  context (`--block-new-web-contents` should prevent one) would be neither intercepted nor
  detected. PB showed that browser-level auto-attach reports `page` targets with their
  `browserContextId`. So Task 2 can add `{"type": "page"}` to the browser-level filter and fail
  closed when the guarded context gets a second page.
- **Teardown.** Removing the browser-wide Fetch (`Fetch.disable` on `bs`, then `bs.detach()`) while
  other contexts keep running was never exercised; every run ended in `browser.close()`. Under
  prerequisite 1 the checkout's browser is closed at the end, so this is moot.
- **The new requirements.** Neither the fail-closed rule of prerequisite 2 (with its frame-id
  tracking) nor the launch-level refuse-all switch of prerequisite 3 was measured.

"""Who reads a filled card number, plus two DOM probes for the checkout test run.

A checkout skimmer that leaves the store's card field in place reads what the shopper types into
it. During the opt-in checkout run the scanner fills a published test card number into the card
input, and this module records the JavaScript stack of every read of it; ``code_origin`` then
decides whose code that stack belongs to, exactly as ``card_watch`` judges card-input insertions.

Page side: an init script (before any page script, with ``behavior.HOOK_PRELUDE`` so the hooked
functions keep their native ``toString()``, and ``card_watch.STACK_WRITER_JS``, the same
CallSite-based stack writer, so ``code_origin.parse_stack`` reads the result) hooks:

- the ``HTMLInputElement.prototype.value`` getter (``via: "value"``): the original getter is
  called, and a read is reported only when the value holds 12 or more ASCII digits (separators
  ignored, the first 64 characters looked at) and the input matches ``CARD_SELECTOR``. A read of
  any other input costs one getter call and a length test;
- the ``FormData`` constructor (``via: "formdata"``), when its form holds a card input whose value
  (read with the original getter) has 12 or more digits. The replacement constructs the native
  object with ``Reflect.construct`` and shares ``FormData.prototype``, so ``instanceof``,
  subclasses and a call without ``new`` behave as before. ``new FormData(form)`` fires the
  form's ``formdata`` event, so page code can run under it: the stack writer's ``nest`` count
  leaves our frame out of such a listener's stack;
- ``EventTarget.prototype.addEventListener`` (``via: "listener"``, through ``HOOK_PRELUDE.wrap``)
  for ``keydown``, ``keyup``, ``keypress``, ``input`` and ``change`` on a card input, reported when
  the listener is added (with the adding code's stack; there is no value yet). The listener itself
  is not wrapped, so ``removeEventListener`` still finds it. A listener on the document or the form
  (delegation) is not seen here; its reads of ``value`` are.

The value getter and FormData use the prelude's ``nativeText`` directly (``wrap`` replaces a plain
method and calls it with ``Reflect.apply``, which neither a getter nor a constructor fits).
``behavior.py`` wraps ``addEventListener`` too: this init script must be added after behavior's,
so our wrapper is the outer one and behavior's URL-less frame is never under a reported stack.

A report is ``{via, stack}`` (plus ``no_hash`` when the browser has no script hash), never the
value or any part of it. It goes through a randomly named Playwright binding the script deletes
from ``window`` at once; only the main frame's reports are kept. A document sends at most
``MAX_SENT_PER_DOCUMENT`` reports with a stack (a skimmer can read ``value`` in a tight loop),
then one ``over`` report per 1 000 further reads. The handler keeps each distinct (via, stack)
once with a ``count``, at most ``MAX_EVENTS`` of them, and counts the rest in ``dropped``: a store
validator reading the field a thousand times takes one slot, not twenty.

``summarize_reads`` judges each read as ``card_watch.summarize`` judges an insertion (same
``owner`` / ``vendors`` / ``verified`` / ``unverifiable`` meaning), with the same known limits: an
owner of ``store`` means no outside frame was on the recorded stack, not proof.

``checkout_snapshot`` and ``place_order_cover`` read the DOM in a fresh isolated world (as
``engine._document_charset`` does), where the page's scripts can't redefine what they call. Neither
scrolls nor changes the page.
"""
import json
import math
import secrets
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urldefrag

from .behavior import HOOK_PRELUDE
from .card_watch import CARD_SELECTOR, STACK_WRITER_JS
from .code_origin import (Frame, blocks_readable, frame_owner, judge_stack, parse_stack, stack_was_cut,
                          trusted_inline_hashes, whole_lines)
from .yara_scan import MAX_BUFFER_BYTES  # the engine's cap on the served body (_served_body)

MAX_EVENTS = 20  # distinct reads kept per load
MAX_STACK_CHARS = 4000
MAX_FRAME_URLS = 10
MAX_URL_CHARS = 300
MAX_SENT_PER_DOCUMENT = 1000  # reports with a stack per document, then one per 1 000 reads
MIN_DIGITS = 12
MAX_IFRAMES = 200  # iframes the snapshot looks at
MAX_HOST_CHARS = 300
MAX_COVER_SCAN = 5000  # elements the cover check looks at for a z-index layer
MAX_BY_CHARS = 100

VIA = ("value", "formdata", "listener")
_VIA = set(VIA)

_INIT_SCRIPT = r"""
(() => {
  const send = window[__NAME__];
  if (typeof send !== 'function') return;
  try { delete window[__NAME__]; } catch (e) {}
""" + HOOK_PRELUDE + r"""
  try {
""" + STACK_WRITER_JS + r"""
    const matches = uncurry(Element.prototype.matches);
    const queryAll = uncurry(Element.prototype.querySelectorAll);
    const listLength = getter(NodeList.prototype, 'length');
    const listItem = uncurry(NodeList.prototype.item);
    const nodeType = getter(Node.prototype, 'nodeType');
    const localName = getter(Element.prototype, 'localName');
    const charCode = uncurry(String.prototype.charCodeAt);
    const construct = Reflect.construct;
    const SELECTOR = __SELECTOR__;
    const TYPES = { keydown: 1, keyup: 1, keypress: 1, input: 1, change: 1 };
    const nest = { depth: 0 };  // our wrappers running their original right now
    let hits = 0;
    let busy = false;  // a report in progress: reads it causes are not reported

    const valueDesc = getDesc(HTMLInputElement.prototype, 'value');
    const valueGet = valueDesc && typeof valueDesc.get === 'function' ? valueDesc.get : null;

    // 12 or more ASCII digits in the first 64 characters (separators ignored)
    const enoughDigits = (v) => {
      if (typeof v !== 'string' || v.length < __MIN__) return false;
      let n = 0;
      const end = v.length < 64 ? v.length : 64;
      for (let i = 0; i < end; i++) {
        const c = charCode(v, i);
        if (c >= 48 && c <= 57 && ++n >= __MIN__) return true;
      }
      return false;
    };
    const isCard = (el) => {
      try { return nodeType(el) === 1 && matches(el, SELECTOR); } catch (e) { return false; }
    };
    const report = (via, fn) => {
      if (busy) return;
      busy = true;
      hits += 1;
      try {
        if (hits <= __SENT__) {
          const msg = { via: via, stack: stackOf(fn) };
          if (site === null || site.hash === null) msg.no_hash = 1;  // page-URL frames can't be matched to served blocks
          send(msg);
        } else if (hits % __SENT__ === 0) send({ via: via, over: __SENT__ });
      } catch (e) {}
      busy = false;
    };

    // the value getter: the original's result, reported when a card input holds a card number
    if (valueGet !== null && valueDesc.configurable) {
      const patched = function () {
        const v = rApply(valueGet, this, arguments);
        try { if (enoughDigits(v) && isCard(this)) report('value', patched); } catch (e) {}
        return v;
      };
      nativeText.set(patched, rApply(fnToString, valueGet, []));
      try { defProp(patched, 'name', { value: valueGet.name }); } catch (e) {}
      try { defProp(patched, 'length', { value: valueGet.length }); } catch (e) {}
      try {
        defProp(HTMLInputElement.prototype, 'value', { get: patched, set: valueDesc.set,
                                                       enumerable: valueDesc.enumerable, configurable: true });
      } catch (e) {}
    }

    // FormData(form): a card input in the form holding a card number
    const formHasCard = (form) => {
      if (valueGet === null || nodeType(form) !== 1) return false;
      const found = queryAll(form, SELECTOR);
      const count = listLength(found);
      for (let i = 0; i < count && i < 50; i++) {
        const el = listItem(found, i);
        if (localName(el) === 'input' && enoughDigits(rApply(valueGet, el, []))) return true;
      }
      return false;
    };
    const fdDesc = getDesc(window, 'FormData');
    const NativeFormData = fdDesc ? fdDesc.value : undefined;
    if (typeof NativeFormData === 'function' && fdDesc.configurable) {
      const FormDataHook = function FormData(form) {
        if (new.target === undefined) return rApply(NativeFormData, this, arguments);  // throws as the native does
        try { if (arguments.length > 0 && form !== null && typeof form === 'object' && formHasCard(form)) report('formdata', FormDataHook); } catch (e) {}
        nest.depth += 1;  // the form's formdata listeners run inside the native constructor
        try {
          return construct(NativeFormData, arguments, new.target === FormDataHook ? NativeFormData : new.target);
        } finally {
          nest.depth -= 1;
        }
      };
      nativeText.set(FormDataHook, rApply(fnToString, NativeFormData, []));
      try {
        defProp(FormDataHook, 'length', { value: NativeFormData.length });
        defProp(FormDataHook, 'prototype', { value: NativeFormData.prototype, writable: false });
        defProp(NativeFormData.prototype, 'constructor', { value: FormDataHook });
        defProp(window, 'FormData', { value: FormDataHook, writable: fdDesc.writable,
                                      enumerable: fdDesc.enumerable, configurable: true });
      } catch (e) {}
    }

    // addEventListener(type, ...) for a keyboard or input event on a card input, when it is added
    let addListener;
    addListener = wrap(EventTarget.prototype, 'addEventListener', function (type) {
      if (typeof type === 'string' && hasOwn(TYPES, type) && isCard(this)) report('listener', addListener);
    }, nest);
    if (addListener) { try { defProp(addListener, 'length', { value: 2 }); } catch (e) {} }
  } catch (e) {}
})();
"""


def _init_script(binding: str) -> str:
    replacements = {
        "__NAME__": json.dumps(binding),
        "__SELECTOR__": json.dumps(CARD_SELECTOR),
        "__FRAMES__": "31",  # one more than code_origin reads, so a deeper stack shows it was cut
        "__STACK__": str(MAX_STACK_CHARS + 1),  # one more than kept, so a longer stack shows it was cut
        "__SENT__": str(MAX_SENT_PER_DOCUMENT),
        "__MIN__": str(MIN_DIGITS),
    }
    script = _INIT_SCRIPT
    for key, value in replacements.items():
        script = script.replace(key, value)
    return script


class CardReadWatcher:
    """Records reads of a filled card number for one load; ``attach()`` before ``new_page()``
    (and after ``BehaviorRecorder.attach``), ``warm_up(page)`` from the eval capture's warm-up."""

    def __init__(self) -> None:
        self.binding = "__" + secrets.token_hex(8)
        self.events: List[Dict[str, Any]] = []  # {"via", "stack", "cut", "no_hash", "count"}
        self.dropped = 0
        self._received = 0  # reports accepted (warm_up waits for one)

    async def attach(self, ctx) -> None:
        await ctx.expose_binding(self.binding, self._on_page_event)
        await ctx.add_init_script(_init_script(self.binding))

    async def warm_up(self, page, wait_s: float = 2.0) -> None:
        """One binding round trip from the main world, then forget it: a detached card input
        holding twelve zeros is read once, so the eval capture's seal learns Playwright's binding
        delivery script before the page's own code runs."""
        import asyncio

        events, dropped, received = [dict(e) for e in self.events], self.dropped, self._received
        try:
            await page.evaluate("(() => { const i = document.createElement('input');"
                                " i.setAttribute('autocomplete', 'cc-number'); i.value = '000000000000';"
                                " return i.value.length; })()")
            waited = 0.0
            while self._received == received and waited < wait_s:
                await asyncio.sleep(0.02)
                waited += 0.02
            await asyncio.sleep(0.05)  # the delivery script runs just after the handler returns
        finally:
            self.events, self.dropped = events, dropped

    def _on_page_event(self, source: Dict[str, Any], payload: Any) -> None:
        try:
            if not isinstance(payload, dict) or payload.get("via") not in _VIA:
                return
            frame = source.get("frame") if isinstance(source, dict) else None
            page = source.get("page") if isinstance(source, dict) else None
            if page is None or frame is None or frame != page.main_frame:
                return  # a subframe's own document (a payment provider's iframe reads its own fields)
            self._received += 1
            if "over" in payload:
                over = payload.get("over")
                if isinstance(over, int) and not isinstance(over, bool) and 0 < over <= MAX_SENT_PER_DOCUMENT:
                    self.dropped += over
                return
            stack = payload.get("stack")
            stack = stack[:MAX_STACK_CHARS + 1] if isinstance(stack, str) else ""
            event = {"via": payload["via"], "stack": whole_lines(stack, MAX_STACK_CHARS),
                     "cut": stack_was_cut(stack), "no_hash": payload.get("no_hash") == 1}
            for kept in self.events:
                if all(kept[k] == event[k] for k in ("via", "stack", "cut", "no_hash")):
                    kept["count"] += 1
                    return
            if len(self.events) >= MAX_EVENTS:
                self.dropped += 1
                return
            event["count"] = 1
            self.events.append(event)
        except Exception as exc:  # a binding handler must never raise into Playwright
            print(f"[card-read] ignored an event: {str(exc)[:200]}")


def summarize_reads(events: List[Dict[str, Any]], site_host: str, page_url: str, served: Optional[bytes],
                    parsed: Optional[Dict[str, Set[Tuple[int, int]]]], charset: Optional[str], *,
                    dropped: int = 0) -> Dict[str, Any]:
    """Each recorded read of the card number, judged like ``card_watch.summarize`` judges an
    insertion: ``{"reads": [{via, owner, vendors, frames, first_unknown, verified, cut, count}],
    "dropped": int, "unverifiable": str | None}``.

    ``page_url`` is the document ``served`` (its HTML bytes, None when there are none) belongs to;
    ``parsed`` is ``EvalCapture.positions_at(page_url)`` (None: no complete parse record);
    ``charset`` is the document's ``characterSet``. ``unverifiable`` and ``verified`` mean exactly
    what they mean in ``card_watch.summarize`` (``served_html``, ``parse_record``, ``charset``,
    ``script_hash``). Identical (via, stack) reads are one entry with their ``count`` added up; at
    most 20 entries are kept, the rest are added to ``dropped``.
    """
    inline = trusted_inline_hashes(served, parsed)
    page = urldefrag(page_url or "")[0]
    whole = bool(served) and len(served) < MAX_BUFFER_BYTES  # the engine cuts a longer body at the cap
    if not whole:
        unverifiable = "served_html"  # type: Optional[str]
    elif parsed is None:
        unverifiable = "parse_record"
    elif not blocks_readable(served, charset):
        unverifiable = "charset"
    else:
        unverifiable = None
    merged = []  # type: List[Dict[str, Any]]
    index = {}  # type: Dict[Tuple[str, str, bool], Dict[str, Any]]
    for event in events:
        via = event.get("via") if event.get("via") in _VIA else ""
        stack = event.get("stack") if isinstance(event.get("stack"), str) else ""
        count = event.get("count")
        count = count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 1
        key = (via, stack, event.get("no_hash") is True)
        if key in index:
            index[key]["count"] += count
        elif len(merged) >= MAX_EVENTS:
            dropped += count
        else:
            index[key] = {"via": via, "stack": stack, "no_hash": key[2], "cut": bool(event.get("cut")),
                          "count": count}
            merged.append(index[key])
    reads = []  # type: List[Dict[str, Any]]
    for event in merged:
        frames = parse_stack(event["stack"])
        if event["no_hash"] and unverifiable is None:
            unverifiable = "script_hash"
        judged = judge_stack(frames, site_host, page, inline,
                             page_frames_checked=unverifiable in (None, "script_hash") and not event["no_hash"])
        reads.append({
            "via": event["via"],
            "owner": judged.owner,
            "vendors": judged.vendors,
            "frames": [frame.url[:MAX_URL_CHARS] for frame in frames[:MAX_FRAME_URLS]],
            "first_unknown": judged.first_unknown[:MAX_URL_CHARS],
            "verified": judged.verified,
            "cut": event["cut"] or stack_was_cut(event["stack"]),
            "count": event["count"],
        })
    return {"reads": reads, "dropped": dropped, "unverifiable": unverifiable}


def is_payment_provider_host(host: str) -> bool:
    """``host`` is under ``code_origin.PAYMENT_PROVIDERS``, by code_origin's own owner logic."""
    if not isinstance(host, str) or not host or len(host) > MAX_HOST_CHARS:
        return False
    return frame_owner(Frame(url="https://" + host.lower() + "/", line=None, eval=False), "", "", None) == "provider"


async def _isolated_eval(cdp: Any, frame_id: str, world_name: str, expression: str) -> Any:
    """The value of ``expression`` in a fresh isolated world of ``frame_id``; None when the world
    couldn't be made or the evaluation threw. CDP errors propagate, as in ``_document_charset``."""
    world = await cdp.send("Page.createIsolatedWorld", {"frameId": frame_id, "worldName": world_name})
    context = world.get("executionContextId") if isinstance(world, dict) else None
    if not isinstance(context, int):
        return None
    out = await cdp.send("Runtime.evaluate", {"expression": expression, "contextId": context,
                                              "returnByValue": True})
    if not isinstance(out, dict) or out.get("exceptionDetails"):
        return None
    result = out.get("result")
    return result.get("value") if isinstance(result, dict) else None


# Card inputs and iframe hosts of the main document. Visible: a non-zero box, and neither the frame
# nor any of its first 50 ancestors is display:none, visibility:hidden (or collapse) or opacity:0.
_SNAPSHOT_JS = r"""
(() => {
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (!(r.width > 0 && r.height > 0)) return false;
    let n = el;
    for (let i = 0; n && n.nodeType === 1 && i < 50; i++, n = n.parentElement) {
      const s = getComputedStyle(n);
      if (s.display === 'none' || s.visibility === 'hidden' || s.visibility === 'collapse'
          || parseFloat(s.opacity) === 0) return false;
    }
    return true;
  };
  const frames = [];
  const all = document.querySelectorAll('iframe');
  for (let i = 0; i < all.length && i < __MAX_IFRAMES__; i++) {
    let host = '';
    try {
      const src = all[i].getAttribute('src');
      if (src) host = new URL(src, document.baseURI).hostname;
    } catch (e) {}
    if (host) frames.push({ host: host.slice(0, __MAX_HOST__ + 1), visible: visible(all[i]) });
  }
  return { card_inputs: document.querySelectorAll(__SELECTOR__).length, frames: frames };
})()
"""


async def checkout_snapshot(cdp: Any, frame_id: str) -> Dict[str, Any]:
    """``{"card_inputs": int, "provider_frames": [{"host", "visible"}]}`` of the main document,
    read in a fresh isolated world: the card inputs (``CARD_SELECTOR``) and the iframes (at most
    200 looked at) whose host is a payment provider's (``code_origin.PAYMENT_PROVIDERS``)."""
    script = (_SNAPSHOT_JS.replace("__SELECTOR__", json.dumps(CARD_SELECTOR))
              .replace("__MAX_IFRAMES__", str(MAX_IFRAMES)).replace("__MAX_HOST__", str(MAX_HOST_CHARS)))
    value = await _isolated_eval(cdp, frame_id, "mandacaru-checkout-snapshot", script)
    out = {"card_inputs": 0, "provider_frames": []}  # type: Dict[str, Any]
    if not isinstance(value, dict):
        return out
    count = value.get("card_inputs")
    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
        out["card_inputs"] = count
    frames = value.get("frames")
    for frame in (frames if isinstance(frames, list) else [])[:MAX_IFRAMES]:
        if not isinstance(frame, dict):
            continue
        host = frame.get("host")
        if is_payment_provider_host(host):
            out["provider_frames"].append({"host": host.lower(), "visible": frame.get("visible") is True})
    return out


# Where Place Order's centre is (viewport CSS pixels) and whether something covers it: what
# elementFromPoint finds there isn't the button or inside it, or a positioned element with
# z-index >= 100 (not the button, an ancestor or a descendant; at most __MAX_SCAN__ looked at)
# covers half the button's area or more. Nothing is scrolled or changed.
_COVER_JS = r"""
(() => {
  const describe = (el) => {
    let out = el.localName || '';
    if (el.id) out += '#' + el.id;
    const list = el.classList;
    for (let i = 0; list && i < list.length && out.length <= __MAX_BY__; i++) out += '.' + list[i];
    return out.slice(0, __MAX_BY__);
  };
  let button = null;
  try { button = document.querySelector(__SELECTOR__); } catch (e) { button = null; }
  if (!button) return { point: null, covered: false, by: '' };
  const r = button.getBoundingClientRect();
  if (!(r.width > 0 && r.height > 0)) return { point: null, covered: false, by: '' };
  const x = r.left + r.width / 2, y = r.top + r.height / 2;
  const vw = innerWidth, vh = innerHeight;  // not documentElement.client*: a quirks-mode page gives the document's size
  if (x < 0 || y < 0 || x >= vw || y >= vh) return { point: null, covered: false, by: 'offscreen' };
  const point = [x, y];
  const top = document.elementFromPoint(x, y);
  if (top === null || !(top === button || button.contains(top))) {
    return { point: point, covered: true, by: top === null ? '' : describe(top) };
  }
  const area = r.width * r.height;
  const all = document.getElementsByTagName('*');
  for (let i = 0; i < all.length && i < __MAX_SCAN__; i++) {
    const el = all[i];
    if (el === button || el.contains(button) || button.contains(el)) continue;
    const b = el.getBoundingClientRect();
    const w = Math.min(b.right, r.right) - Math.max(b.left, r.left);
    const h = Math.min(b.bottom, r.bottom) - Math.max(b.top, r.top);
    if (w <= 0 || h <= 0 || w * h < area / 2) continue;
    const s = getComputedStyle(el);
    if (s.position === 'static' || !(parseInt(s.zIndex, 10) >= 100)) continue;
    if (s.display === 'none' || s.visibility === 'hidden') continue;
    return { point: point, covered: true, by: describe(el) };
  }
  return { point: point, covered: false, by: '' };
})()
"""


async def place_order_cover(cdp: Any, frame_id: str, selector: str) -> Dict[str, Any]:
    """``{"point": [x, y] | None, "covered": bool, "by": str}`` for the Place Order button
    (``selector``, the first match) in the main document, read in a fresh isolated world.

    ``point`` is the button's centre in viewport CSS pixels (what ``page.mouse.click`` takes).
    No button, or one without a box, gives ``{"point": None, "covered": False, "by": ""}``; a
    centre outside the viewport gives ``by: "offscreen"`` (the caller scrolls and asks again).
    ``by`` names the covering element as ``tag#id.class``, at most 100 characters."""
    script = (_COVER_JS.replace("__SELECTOR__", json.dumps(selector if isinstance(selector, str) else ""))
              .replace("__MAX_SCAN__", str(MAX_COVER_SCAN)).replace("__MAX_BY__", str(MAX_BY_CHARS)))
    value = await _isolated_eval(cdp, frame_id, "mandacaru-place-order", script)
    out = {"point": None, "covered": False, "by": ""}  # type: Dict[str, Any]
    if not isinstance(value, dict):
        return out
    by = value.get("by")
    out["by"] = by[:MAX_BY_CHARS] if isinstance(by, str) else ""
    point = value.get("point")
    if (isinstance(point, list) and len(point) == 2
            and all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) for v in point)):
        out["point"] = [float(point[0]), float(point[1])]
        out["covered"] = value.get("covered") is True
    elif out["by"] != "offscreen":
        out["by"] = ""
    return out

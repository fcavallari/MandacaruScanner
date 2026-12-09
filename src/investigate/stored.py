"""Tools 2 and 6: stored content decoded and scored, every hit attributed.

The scanner has no access to a target's database, so this reads an export of it (``sqldump``):
``scan_dump(path)``. ``StoredScanner`` takes rows one by one, so the same logic serves any other
row source (the tests feed it rows directly).

Tool 2. Every row of ``wp_posts`` (every status, revisions and autosaves included), ``wp_postmeta``
(Elementor's ``_elementor_data``, custom-code fields), ``wp_options`` (widgets, theme mods, header and
footer code plugins, payment gateway settings) and any other table (snippet plugins such as Code
Snippets' ``wp_snippets``) is looked at when a cell carries something worth decoding (markup, a
page-builder container, a decoder call, a long base64 run). The cell and every layer
``layers.decode_layers`` peels off it are searched for code (``scripts.extract``: script blocks,
inline handlers, ``javascript:`` URLs; a layer that is bare JavaScript counts as one script), and
each piece is scored by ``heuristics.analyze``. The pages WooCommerce uses as checkout, cart and my
account (``woocommerce_*_page_id``), their revisions and their meta are scored as those pages and
listed first. Table prefixes are kept apart, so a multisite export works per site.

Tool 6. Each database finding gets ``attribution``: for a post, its ID, title, type, status,
``post_modified`` and author, and its revision history (revision ID, author, date, whether it holds
the flagged script), naming the first revision that holds it; for a meta row, the meta ID and key
and the post's attribution; for an option, its name and autoload flag. An author is reported with
login, email, display name, roles, registration date and whatever last-login record the export
holds (usermeta keys such as ``last_login`` or ``wc_last_active``, ``session_tokens`` login times,
Wordfence's ``wflogins`` table).

Read-only, nothing evaluated.
"""
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..scanner.site_identity import host_of
from .heuristics import analyze
from .layers import decode_layers, line_col
from .report import LOW_SCORE, EvidenceStore, clip, make_finding, sha256_hex
from .scripts import extract, normalized
from .sqldump import iter_rows

WOO_PAGES = {"woocommerce_checkout_page_id": "checkout", "woocommerce_cart_page_id": "cart",
             "woocommerce_myaccount_page_id": "my-account"}
MAX_CELL_CHARS = 20_000_000
MAX_REVISIONS = 200
_TRIGGER_RE = re.compile(
    r"<script|javascript:|\son[a-z]{2,30}\s{0,5}=|\[vc_raw_(?:js|html)|\[et_pb_(?:fullwidth_)?code|atob\s{0,5}\("
    r"|fromCharCode|eval\s{0,5}\(|Function\s{0,5}\(|WebSocket|%3Cscript|\\x3c|\\u003c|&lt;script|[A-Za-z0-9+/]{60}",
    re.IGNORECASE)
_JSISH_RE = re.compile(r"\bfunction\b|=>|\bvar\s|\blet\s|\bconst\s|document\.|window\.")
_TAGGED_RE = re.compile(r"<[a-zA-Z!/]")
_CODE_NAME_RE = re.compile(r"(?:^|[_-])(?:js|javascript|script|scripts|code|header|footer|head|body|custom|snippet|"
                           r"tracking|analytics|pixel|html)(?:$|[_-])", re.IGNORECASE)
_ROLE_RE = re.compile(r's:\d{1,4}:"([^"]{1,100})";b:1;')
_SESSION_LOGIN_RE = re.compile(r's:5:"login";i:(\d{9,11});')
_LAST_LOGIN_KEY_RE = re.compile(r"last[_-]?(?:login|active|seen|visit)|^wc_last_active$", re.IGNORECASE)
_ROLE_SUFFIXES = (("postmeta", {"meta_key", "meta_value", "post_id"}), ("posts", {"post_content", "post_type"}),
                  ("options", {"option_name", "option_value"}), ("usermeta", {"meta_key", "user_id"}),
                  ("users", {"user_login", "user_registered"}), ("wflogins", {"userid", "action", "ctime"}))


def table_role(table: str, columns: Sequence[str]) -> Tuple[Optional[str], str]:
    """``(role, prefix)``: role posts | postmeta | options | users | usermeta | wflogins | None."""
    names = {c.lower() for c in columns}
    lowered = table.lower()
    for suffix, needed in _ROLE_SUFFIXES:
        if lowered.endswith(suffix) and needed <= names:
            return suffix, table[:len(table) - len(suffix)]
    return None, ""


def _row(columns: Sequence[str], values: Sequence[Any]) -> Dict[str, Any]:
    return {c.lower(): v for c, v in zip(columns, values)}


def _text(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return value[:MAX_CELL_CHARS]
    if isinstance(value, bytes):
        return value[:MAX_CELL_CHARS].decode("utf-8", "replace")
    return None


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def analyze_value(text: str, page_kind: Optional[str], site_host: Optional[str], code_column: bool = False,
                  allow: Iterable[str] = ()) -> List[Dict[str, Any]]:
    """Every piece of code in ``text`` and its decoded layers, scored. Each unit: ``kind``, ``src``,
    ``code``, ``analysis``, ``steps``, ``layer`` (the decoded text it sat in), ``encoded`` (the
    outermost stored span it came from, "" when it is stored as is), ``line`` / ``column`` in that
    layer, ``origin_line`` / ``origin_column`` in ``text``, ``fingerprint``."""
    allow = list(allow)
    layers = decode_layers(text)
    sources = [{"steps": [], "text": text, "origin": 0, "root_encoded": "", "depth": 0}] + layers
    units: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    # A value that is itself one container (a JSON document, entity-encoded HTML) is read through
    # its decoded layers only: its raw text would give the same code half-escaped.
    whole = any(layer["depth"] == 1 and layer["root_encoded"] == text for layer in layers)
    for source in sources:
        if whole and source["depth"] == 0:
            continue
        body = source["text"]
        found = extract(body)
        bare = not _TAGGED_RE.search(body) and _JSISH_RE.search(body)
        if not found and bare and (source["depth"] > 0 or code_column):
            found = [{"kind": "raw", "src": None, "text": body, "line": 1, "column": 1, "offset": 0}]
        for script in found:
            code = script["text"] if script["kind"] != "external" else ""
            key = sha256_hex((script.get("src") or "").encode() + b"\0" + normalized(code).encode("utf-8", "replace"))
            if key in seen:
                continue
            seen.add(key)
            result = analyze(code, page_kind=page_kind, site_host=site_host, src=script.get("src"), allow=allow)
            origin_line, origin_column = line_col(text, source["origin"] or 0)
            units.append({
                "kind": script["kind"], "src": script.get("src"), "code": code, "analysis": result,
                "steps": list(source["steps"]), "layer": body, "encoded": source.get("root_encoded") or "",
                "line": script["line"], "column": script["column"],
                "origin_line": origin_line, "origin_column": origin_column,
                "fingerprint": sha256_hex(normalized(code or script.get("src") or "").encode("utf-8", "replace")),
            })
    return units


class StoredScanner:
    """Feed rows with ``feed(table, columns, values)``; ``finish()`` returns the findings.

    ``woo_pages`` and ``site_hosts`` (``{prefix: {page_id: kind}}`` / ``{prefix: host}``) come from
    a first look at the options (``scan_dump`` does that pass); without them pages are scored as
    ordinary pages."""

    def __init__(self, evidence: Optional[EvidenceStore] = None, allow: Iterable[str] = (),
                 woo_pages: Optional[Dict[str, Dict[int, str]]] = None,
                 site_hosts: Optional[Dict[str, str]] = None, min_score: int = LOW_SCORE) -> None:
        self.evidence = evidence or EvidenceStore()
        self.allow = list(allow)
        self.woo_pages = woo_pages or {}
        self.site_hosts = site_hosts or {}
        self.min_score = min_score
        self.findings: List[Dict[str, Any]] = []
        self.posts: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self.fingerprints: Dict[Tuple[str, int], Set[str]] = {}
        self.users: Dict[int, Dict[str, Any]] = {}
        self.usermeta: Dict[int, Dict[str, Any]] = {}
        self.logins: Dict[int, Dict[str, Any]] = {}
        self.rows_seen = 0
        self.cells_analyzed = 0

    # ---------- the pass

    def _page_kind(self, prefix: str, post_id: Optional[int], parent: Optional[int] = None) -> Optional[str]:
        pages = self.woo_pages.get(prefix, {})
        for candidate in (post_id, parent):
            if candidate is not None and candidate in pages:
                return pages[candidate]
        return None

    def feed(self, table: str, columns: Sequence[str], values: Sequence[Any]) -> None:
        self.rows_seen += 1
        role, prefix = table_role(table, columns)
        row = _row(columns, values)
        if role == "posts":
            self._post(table, prefix, columns, values, row)
        elif role == "postmeta":
            post_id = _int(row.get("post_id"))
            parent = self.posts.get((prefix, post_id or -1), {}).get("post_parent")
            meta_key = _text(row.get("meta_key")) or ""
            self._cells(table, prefix, columns, values, ["meta_value"],
                        {"meta_id": row.get("meta_id"), "post_id": post_id, "meta_key": clip(meta_key, 200)},
                        self._page_kind(prefix, post_id, parent), code_column=bool(_CODE_NAME_RE.search(meta_key)))
        elif role == "options":
            name = _text(row.get("option_name")) or ""
            self._cells(table, prefix, columns, values, ["option_value"],
                        {"option_id": row.get("option_id"), "option_name": clip(name, 200),
                         "autoload": _text(row.get("autoload"))},
                        None, code_column=bool(_CODE_NAME_RE.search(name)))
        elif role == "users":
            self._user(row)
        elif role == "usermeta":
            self._usermeta(row)
        elif role == "wflogins":
            self._wflogin(row)
        else:
            strings = [c for c, v in zip(columns, values) if isinstance(v, (str, bytes))]
            self._cells(table, prefix, columns, values, strings, {"row": values[0] if values else None}, None,
                        code_column=table.lower().endswith("snippets"))

    def _post(self, table: str, prefix: str, columns: Sequence[str], values: Sequence[Any],
              row: Dict[str, Any]) -> None:
        post_id = _int(row.get("id"))
        parent = _int(row.get("post_parent"))
        meta = {key: (clip(row.get(key), 300) if isinstance(row.get(key), str) else row.get(key))
                for key in ("post_type", "post_status", "post_title", "post_name", "post_date",
                            "post_modified", "post_author")}
        meta["post_parent"] = parent
        meta["post_author"] = _int(row.get("post_author"))
        if post_id is not None:
            self.posts[(prefix, post_id)] = meta
        kind = self._page_kind(prefix, post_id, parent if meta.get("post_type") == "revision" else None)
        fingerprints = self.fingerprints.setdefault((prefix, post_id if post_id is not None else -1), set())
        self._cells(table, prefix, columns, values, ["post_content", "post_excerpt"],
                    {"row": post_id, "post_id": post_id, "post_type": meta.get("post_type"),
                     "post_status": meta.get("post_status"), "post_parent": parent},
                    kind, fingerprints=fingerprints, code_column=meta.get("post_type") in ("wpcode", "wp_template_part"))

    def _cells(self, table: str, prefix: str, columns: Sequence[str], values: Sequence[Any],
               wanted: Sequence[str], ids: Dict[str, Any], page_kind: Optional[str],
               fingerprints: Optional[Set[str]] = None, code_column: bool = False) -> None:
        lowered = [c.lower() for c in columns]
        for name in wanted:
            if name.lower() not in lowered:
                continue
            index = lowered.index(name.lower())
            text = _text(values[index]) if index < len(values) else None
            if not text or not (_TRIGGER_RE.search(text) or (code_column and _JSISH_RE.search(text))):
                continue
            self.cells_analyzed += 1
            units = analyze_value(text, page_kind, self.site_hosts.get(prefix), code_column, self.allow)
            for unit in units:
                if fingerprints is not None:
                    fingerprints.add(unit["fingerprint"])
                if unit["analysis"]["score"] < self.min_score:
                    continue
                self.findings.append(self._finding(table, prefix, columns[index], ids, page_kind, text, unit))

    def _finding(self, table: str, prefix: str, column: str, ids: Dict[str, Any], page_kind: Optional[str],
                 stored: str, unit: Dict[str, Any]) -> Dict[str, Any]:
        label = "{}-{}-{}".format(table, column, ids.get("row") or ids.get("meta_id") or ids.get("option_name"))
        evidence = [self.evidence.save(label + "-stored", stored)]
        if unit["steps"]:
            evidence.append(self.evidence.save(label + "-decoded", unit["layer"]))
        if unit["code"]:
            evidence.append(self.evidence.save(label + "-script", unit["code"]))
        location = {"kind": "db", "table": table, "column": column,
                    "position": {"line": unit["line"], "column": unit["column"],
                                 "stored_line": unit["origin_line"], "stored_column": unit["origin_column"]}}
        location.update({k: v for k, v in ids.items() if v is not None})
        analysis = unit["analysis"]
        title = "{} {} in {}.{}".format(
            "Script" if unit["kind"] in ("inline", "raw") else unit["kind"].replace("_", " ").capitalize(),
            "from " + clip(unit["src"], 200) if unit["src"] else "", table, column).replace("  ", " ")
        return make_finding(
            "stored_content", location, heuristics=analysis["reasons"],
            encoded=unit["encoded"] or (unit["src"] or unit["code"]), steps=unit["steps"],
            decoded=unit["code"] or unit["src"], evidence=evidence, title=title,
            decoded_urls=analysis["decoded_urls"], hosts=analysis["hosts"], script_kind=unit["kind"],
            priority=page_kind, fingerprint=unit["fingerprint"], prefix=prefix)

    # ---------- users

    def _user(self, row: Dict[str, Any]) -> None:
        user_id = _int(row.get("id"))
        if user_id is None:
            return
        self.users[user_id] = {key: clip(row.get(key), 200) if isinstance(row.get(key), str) else row.get(key)
                               for key in ("user_login", "user_email", "display_name", "user_registered",
                                           "user_status", "user_url")}

    def _usermeta(self, row: Dict[str, Any]) -> None:
        user_id = _int(row.get("user_id"))
        key = _text(row.get("meta_key")) or ""
        value = _text(row.get("meta_value")) or ""
        if user_id is None:
            return
        meta = self.usermeta.setdefault(user_id, {})
        if key.endswith("capabilities"):
            meta.setdefault("roles", {})[key[:-len("capabilities")] or "_"] = _ROLE_RE.findall(value)[:10]
        elif key == "session_tokens":
            meta["session_logins"] = sorted({int(t) for t in _SESSION_LOGIN_RE.findall(value)})[-10:]
        elif _LAST_LOGIN_KEY_RE.search(key):
            meta.setdefault("last_login", {})[clip(key, 80)] = clip(value, 200)

    def _wflogin(self, row: Dict[str, Any]) -> None:
        user_id = _int(row.get("userid"))
        if user_id is None or str(row.get("action")) != "loginOK":
            return
        ctime = row.get("ctime")
        best = self.logins.get(user_id)
        if best is None or (isinstance(ctime, (int, float)) and ctime > best.get("ctime", 0)):
            self.logins[user_id] = {"ctime": ctime, "source": "wflogins"}

    def author(self, user_id: Optional[int]) -> Optional[Dict[str, Any]]:
        if user_id is None:
            return None
        out: Dict[str, Any] = {"user_id": user_id}
        out.update(self.users.get(user_id, {"missing": True}))
        meta = self.usermeta.get(user_id, {})
        for key in ("roles", "last_login", "session_logins"):
            if key in meta:
                out[key] = meta[key]
        if user_id in self.logins:
            out["wordfence_last_login"] = self.logins[user_id]
        return out

    # ---------- attribution

    def _post_attribution(self, prefix: str, post_id: Optional[int], fingerprint: Optional[str]) -> Dict[str, Any]:
        post = self.posts.get((prefix, post_id or -1))
        if post is None:
            return {"post_id": post_id, "missing": True}
        owner_id = post_id
        if post.get("post_type") == "revision" and post.get("post_parent"):
            owner_id = post["post_parent"]
        owner = self.posts.get((prefix, owner_id), post)
        revisions = sorted(((pid, p) for (pfx, pid), p in self.posts.items()
                            if pfx == prefix and p.get("post_parent") == owner_id and p.get("post_type") == "revision"),
                           key=lambda item: (str(item[1].get("post_date") or ""), item[0]))
        history = []
        first = None
        for rid, rev in revisions[:MAX_REVISIONS]:
            holds = bool(fingerprint) and fingerprint in self.fingerprints.get((prefix, rid), set())
            author = self.users.get(rev.get("post_author") or -1, {})
            entry = {"revision_id": rid, "date": rev.get("post_date"), "modified": rev.get("post_modified"),
                     "author_id": rev.get("post_author"), "author": author.get("user_login"),
                     "name": rev.get("post_name"), "contains_block": holds}
            history.append(entry)
            if holds and first is None:
                first = dict(entry, author_details=self.author(rev.get("post_author")))
        return {
            "post_id": owner_id, "post_title": owner.get("post_title"), "post_type": owner.get("post_type"),
            "post_status": owner.get("post_status"), "post_date": owner.get("post_date"),
            "post_modified": owner.get("post_modified"), "author": self.author(owner.get("post_author")),
            "hit_row": post_id if post_id != owner_id else None,
            "current_contains_block": bool(fingerprint) and fingerprint in self.fingerprints.get((prefix, owner_id), set()),
            "revisions": history, "revisions_more": max(0, len(revisions) - MAX_REVISIONS),
            "first_revision_with_block": first,
        }

    def _fold_revisions(self) -> None:
        """One finding per (post, column, script): the same block in a post's revisions and
        autosaves is listed under ``also_in_rows`` of the post's own finding (or the first one)."""
        kept: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        out: List[Dict[str, Any]] = []
        for finding in self.findings:
            location = finding["location"]
            if location.get("post_id") is None or location.get("meta_key") is not None:
                out.append(finding)
                continue
            owner = location["post_id"]
            if location.get("post_type") == "revision" and location.get("post_parent"):
                owner = location["post_parent"]
            key = (finding.get("prefix"), location["table"], location["column"], owner, finding.get("fingerprint"))
            held = kept.get(key)
            if held is None:
                kept[key] = finding
                finding["also_in_rows"] = []
                out.append(finding)
                continue
            if held["location"].get("post_type") == "revision" and location.get("post_type") != "revision":
                finding["also_in_rows"] = held["also_in_rows"] + [held["location"].get("post_id")]
                out[out.index(held)] = finding
                kept[key] = finding
            else:
                held["also_in_rows"].append(location.get("post_id"))
        self.findings = out

    def finish(self) -> List[Dict[str, Any]]:
        self._fold_revisions()
        for finding in self.findings:
            location = finding["location"]
            prefix = finding.pop("prefix", "")
            fingerprint = finding.get("fingerprint")
            if location.get("option_name") is not None:
                finding["attribution"] = {"option_name": location["option_name"],
                                          "autoload": location.get("autoload")}
            elif location.get("meta_key") is not None:
                finding["attribution"] = {"meta_id": location.get("meta_id"), "meta_key": location["meta_key"],
                                          "post": self._post_attribution(prefix, location.get("post_id"), None)}
            elif location.get("post_id") is not None:
                finding["attribution"] = self._post_attribution(prefix, location["post_id"], fingerprint)
        return self.findings


def first_pass(path: str) -> Tuple[Dict[str, Dict[int, str]], Dict[str, str]]:
    """The WooCommerce page IDs and the site host of every table prefix, from the options tables."""
    pages: Dict[str, Dict[int, str]] = {}
    hosts: Dict[str, str] = {}
    for table, columns, values in iter_rows(path):
        role, prefix = table_role(table, columns)
        if role != "options":
            continue
        row = _row(columns, values)
        name = _text(row.get("option_name")) or ""
        value = _text(row.get("option_value")) or ""
        if name in WOO_PAGES and _int(value):
            pages.setdefault(prefix, {})[int(value)] = WOO_PAGES[name]
        elif name in ("home", "siteurl") and host_of(value):
            hosts.setdefault(prefix, host_of(value))
    return pages, hosts


def scan_dump(path: str, evidence: Optional[EvidenceStore] = None, allow: Iterable[str] = (),
              min_score: int = LOW_SCORE) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Tools 2 and 6 over a database export: ``(findings, context)``."""
    pages, hosts = first_pass(path)
    scanner = StoredScanner(evidence, allow, pages, hosts, min_score)
    for table, columns, values in iter_rows(path):
        scanner.feed(table, columns, values)
    findings = scanner.finish()
    context = {"woocommerce_pages": {p: {str(k): v for k, v in m.items()} for p, m in pages.items()},
               "site_hosts": hosts, "rows": scanner.rows_seen, "cells_analyzed": scanner.cells_analyzed}
    return findings, context

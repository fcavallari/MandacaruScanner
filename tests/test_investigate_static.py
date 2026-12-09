"""Tools 1, 2, 5 and 6 (``src/investigate``): pure, no browser and no network."""
import base64
import hashlib
import json
import os

import pytest

from investigate_fixtures import (GENUINE_GA, GENUINE_GTAG, GENUINE_GTM, LOADER_HOST, LOADER_URL, POST_CONTENT,
                                  SOCKET_HOST, SOCKET_URL, b64, case_dump, fake_ga, loader_js, rawurlencode,
                                  sql_dump, wpbakery)


# ---------- tool 1: forms and alignment


@pytest.mark.parametrize("pad", ["", "x", "xy", "xyz", "abcd"])
def test_base64_found_at_every_alignment_inside_a_longer_string(pad):
    from mandacaru.src.investigate.indicators import search_text

    blob = b64("var cfg={u:'" + pad + "https://" + LOADER_HOST + "/a.js',t:1};")
    # wrapped in quotes, so the run is a literal of its own
    matches = search_text("x = '" + blob + "';", [LOADER_HOST])
    assert matches, pad
    top = matches[0]
    assert top["encoding"] == "base64" and top["steps"] == []
    assert LOADER_HOST in top["decoded"]


@pytest.mark.parametrize("encoded, encoding", [
    (LOADER_HOST, "plain"),
    (LOADER_HOST[::-1], "reversed"),
    ("".join("%%%02X" % b for b in LOADER_HOST.encode()), "urlencoded_all"),
    ("".join("\\x%02x" % b for b in LOADER_HOST.encode()), "hex_escape"),
    ("".join("\\u%04x" % ord(c) for c in LOADER_HOST), "unicode_escape"),
    ("".join("&#%d;" % ord(c) for c in LOADER_HOST), "html_entities"),
    ("String.fromCharCode(" + ", ".join(str(ord(c)) for c in LOADER_HOST) + ")", "fromCharCode"),
    ("String.fromCharCode(" + ",".join(hex(ord(c)) for c in LOADER_HOST) + ")", "fromCharCode_hex"),
])
def test_each_form_is_named_by_the_encoding_that_matched(encoded, encoding):
    from mandacaru.src.investigate.indicators import search_text

    matches = search_text("var a = 1;\nvar u = '" + encoded + "';\n", [LOADER_HOST])
    assert matches, encoding
    assert matches[0]["encoding"] == encoding
    assert matches[0]["line"] == 2
    assert LOADER_HOST in matches[0]["decoded"].lower()


def test_base64_of_reversed_and_of_urlencoded():
    from mandacaru.src.investigate.indicators import search_text

    reversed_hit = search_text("q='" + b64(SOCKET_URL[::-1]) + "'", [SOCKET_HOST])
    assert reversed_hit[0]["encoding"] == "base64_reversed"
    assert SOCKET_URL in reversed_hit[0]["decoded"]
    url = "https://" + LOADER_HOST + "/?a=1&b=2"
    pct_hit = search_text("q='" + b64(rawurlencode(url)) + "'", [url])
    assert pct_hit[0]["encoding"] == "base64_urlencoded"


def test_short_indicators_are_refused():
    from mandacaru.src.investigate.indicators import indicator_forms

    with pytest.raises(ValueError):
        indicator_forms("a.b")


# ---------- the case: tool 1 through every layer


def test_tool1_finds_the_loader_host_inside_the_wpbakery_raw_js_element():
    from mandacaru.src.investigate.indicators import search_text

    matches = search_text(POST_CONTENT, [LOADER_HOST])
    assert len(matches) == 1, matches  # one stored span, every path folded into it
    match = matches[0]
    assert match["steps"] == ["wpbakery:vc_raw_js", "base64", "rawurldecode"]
    assert match["encoding"] == "base64"
    assert LOADER_URL in match["decoded"]
    # the hit sits where the stored element's base64 starts
    assert POST_CONTENT[match["offset"]:].startswith(b64(rawurlencode(fake_ga()))[:20])
    assert any(p[-1] == "plain" for p in match["paths"])  # the fully decoded URL layer too


def test_tool1_finds_the_socket_host_in_the_loader():
    from mandacaru.src.investigate.indicators import search_text

    js = loader_js()
    assert SOCKET_HOST not in js and SOCKET_HOST[::-1] not in js
    matches = search_text(js, [SOCKET_HOST])
    assert matches and matches[0]["encoding"] == "base64_reversed" and matches[0]["steps"] == []
    assert SOCKET_URL in matches[0]["decoded"]


def test_tool1_over_files_reports_path_line_and_column(tmp_path):
    from mandacaru.src.investigate.indicators import search_files
    from mandacaru.src.investigate.report import EvidenceStore

    site = tmp_path / "site" / "wp-content" / "uploads"
    site.mkdir(parents=True)
    (site / "data.js").write_text("/* jquery */\n" + loader_js() + "\n")
    (site / "clean.txt").write_text("nothing here\n")
    findings = search_files(str(tmp_path / "site"), [SOCKET_HOST], EvidenceStore(str(tmp_path / "ev")))
    assert len(findings) == 1
    finding = findings[0]
    assert finding["location"]["path"] == os.path.join("wp-content", "uploads", "data.js")
    assert finding["location"]["line"] == 2 and finding["location"]["column"] > 1
    assert finding["severity"] == "high" and finding["encoding"] == "base64_reversed"
    ev = finding["evidence"][0]
    assert ev["path"].endswith(".txt") and hashlib.sha256(open(ev["path"], "rb").read()).hexdigest() == ev["sha256"]


def test_tool1_over_a_database_export(tmp_path):
    from mandacaru.src.investigate.indicators import search_dump

    dump = tmp_path / "db.sql"
    dump.write_text(case_dump())
    findings = search_dump(str(dump), [LOADER_HOST])
    rows = sorted((f["location"]["table"], f["location"]["column"], f["location"]["row"]) for f in findings)
    assert rows == [("wp_posts", "post_content", 8), ("wp_posts", "post_content", 431)]
    assert all(f["steps"][:3] == ["wpbakery:vc_raw_js", "base64", "rawurldecode"] for f in findings)


# ---------- tool 5: heuristics


def test_the_fake_google_analytics_injector_scores_high():
    from mandacaru.src.investigate.heuristics import analyze

    code = fake_ga()[len("<script>"):-len("</script>")]
    result = analyze(code, page_kind="checkout", site_host="shop.example")
    ids = {r["id"] for r in result["reasons"]}
    assert {"url_from_atob", "analytics_vendor_arg_unused", "analytics_wrapper_altered",
            "analytics_wrapper_decodes", "encoded_url_literal", "offsite_host_on_checkout"} <= ids
    assert result["severity"] == "high"
    assert LOADER_URL in result["decoded_urls"]
    assert LOADER_HOST in result["hosts"]


@pytest.mark.parametrize("snippet", [GENUINE_GA, GENUINE_GTM, GENUINE_GTAG])
def test_genuine_analytics_snippets_are_not_flagged(snippet):
    from mandacaru.src.investigate.heuristics import analyze
    from mandacaru.src.investigate.report import LOW_SCORE
    from mandacaru.src.investigate.scripts import extract

    for script in extract(snippet):
        code = script["text"] if script["kind"] != "external" else ""
        result = analyze(code, page_kind="checkout", site_host="shop.example", src=script["src"])
        assert result["score"] < LOW_SCORE, result["reasons"]
        assert result["score"] == 0, result["reasons"]


def test_the_loader_shows_obfuscator_io_and_a_socket_code_loader():
    from mandacaru.src.investigate.heuristics import analyze

    result = analyze(loader_js(), page_kind="checkout", site_host="shop.example")
    ids = {r["id"] for r in result["reasons"]}
    assert {"obfuscator_string_array", "obfuscator_rc4_decoder", "obfuscator_self_defending", "self_removal",
            "websocket_code_loader", "encoded_reversed_url_literal", "url_from_atob", "url_from_reversed",
            "blob_script", "offsite_host_on_checkout"} <= ids
    assert SOCKET_URL in result["decoded_urls"]
    assert result["severity"] == "high"


def test_minified_concatenation_alone_stays_below_the_report_threshold():
    from mandacaru.src.investigate.heuristics import analyze
    from mandacaru.src.investigate.report import LOW_SCORE

    webpack = 'function l(e){var t=document.createElement("script");t.src=r.p+""+e+".js";document.head.appendChild(t)}'
    assert analyze(webpack)["score"] < LOW_SCORE
    assert analyze("var f = new Function('a', 'return a');")["score"] < LOW_SCORE


def test_header_and_frame_reasons():
    from mandacaru.src.investigate.heuristics import frame_reasons, header_reasons

    assert header_reasons({"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"}, True)[0]["id"] \
        == "no_store_wildcard_cors"
    assert header_reasons({"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"}, False) == []
    big = "function a(){return 1}\n" * 1000
    ids = {r["id"] for r in frame_reasons(big, executed=True)}
    assert ids == {"ws_frame_javascript", "ws_message_executed"}
    assert frame_reasons("x" * 20000, executed=False) == []


# ---------- tools 2 and 6: the stored content


def test_tool2_flags_the_wpbakery_element_and_tool6_names_who_added_it(tmp_path):
    from mandacaru.src.investigate.report import EvidenceStore
    from mandacaru.src.investigate.stored import scan_dump

    dump = tmp_path / "db.sql"
    dump.write_text(case_dump())
    findings, context = scan_dump(str(dump), EvidenceStore(str(tmp_path / "ev")))
    assert context["woocommerce_pages"] == {"wp_": {"8": "checkout", "9": "cart"}}
    assert context["site_hosts"] == {"wp_": "shop.example"}
    assert len(findings) == 1, [(f["location"], f["heuristics"]) for f in findings]
    finding = findings[0]
    location = finding["location"]
    assert (location["table"], location["column"], location["post_id"]) == ("wp_posts", "post_content", 8)
    assert finding["priority"] == "checkout" and finding["severity"] == "high"
    assert finding["steps"] == ["wpbakery:vc_raw_js", "base64", "rawurldecode"]
    assert finding["encoded"] == b64(rawurlencode(fake_ga()))
    assert "atob(r)" in finding["decoded"]
    assert LOADER_URL in finding["decoded_urls"]
    ids = {h["id"] for h in finding["heuristics"]}
    assert {"analytics_vendor_arg_unused", "url_from_atob", "offsite_host_on_checkout"} <= ids
    assert finding["also_in_rows"] == [431]
    labels = [e["label"] for e in finding["evidence"]]
    assert any(l.endswith("-stored") for l in labels) and any(l.endswith("-decoded") for l in labels)

    attribution = finding["attribution"]
    assert attribution["post_id"] == 8 and attribution["post_modified"] == "2026-11-20 03:14:00"
    assert [r["revision_id"] for r in attribution["revisions"]] == [120, 431]
    assert [r["contains_block"] for r in attribution["revisions"]] == [False, True]
    first = attribution["first_revision_with_block"]
    assert first["revision_id"] == 431 and first["date"] == "2026-11-20 03:14:00"
    author = first["author_details"]
    assert author["user_login"] == "wp_support_7" and author["user_registered"] == "2026-11-19 22:41:05"
    assert author["roles"] == {"wp_": ["administrator"]}
    assert author["session_logins"] == [1763591999]
    assert attribution["author"]["user_login"] == "shopowner"


def test_tool2_decodes_elementor_and_divi_containers_and_reports_options():
    from mandacaru.src.investigate.stored import StoredScanner

    scanner = StoredScanner(woo_pages={"wp_": {8: "checkout"}}, site_hosts={"wp_": "shop.example"})
    # as wp_json_encode stores it: slashes escaped, so the close tag reads <\/script>
    elementor = json.dumps([{"elType": "widget", "widgetType": "html", "settings": {"html": fake_ga()}}])
    elementor = elementor.replace("/", "\\/")
    scanner.feed("wp_postmeta", ["meta_id", "post_id", "meta_key", "meta_value"], [5, 8, "_elementor_data", elementor])
    divi = "[et_pb_code]" + fake_ga().replace("<", "&lt;").replace(">", "&gt;") + "[/et_pb_code]"
    scanner.feed("wp_posts", ["ID", "post_author", "post_content", "post_type", "post_status", "post_parent"],
                 [21, 1, divi, "page", "publish", 0])
    scanner.feed("wp_options", ["option_id", "option_name", "option_value", "autoload"],
                 [70, "ihaf_insert_footer", "<script>" + loader_js() + "</script>", "yes"])
    findings = scanner.finish()
    by_table = {f["location"]["table"]: f for f in findings}
    meta = by_table["wp_postmeta"]
    assert meta["steps"][0].startswith("json:") and meta["priority"] == "checkout"
    assert meta["attribution"]["meta_key"] == "_elementor_data" and meta["attribution"]["meta_id"] == 5
    assert by_table["wp_posts"]["steps"] == ["divi:et_pb_code", "html_entities"]
    option = by_table["wp_options"]
    assert option["attribution"] == {"option_name": "ihaf_insert_footer", "autoload": "yes"}
    assert SOCKET_URL in option["decoded_urls"]


def test_tool2_extracts_handlers_and_javascript_urls_with_positions():
    from mandacaru.src.investigate.scripts import extract

    html = ('<p>x</p>\n<img src=x onerror="eval(atob(\'YWxlcnQoMSk=\'))">\n'
            '<a href="javascript:void(document.body.appendChild(document.createElement(\'script\')))">go</a>')
    found = extract(html)
    kinds = [(s["kind"], s["line"]) for s in found]
    assert kinds == [("handler", 2), ("javascript_url", 3)]
    assert found[0]["column"] == html.split("\n")[1].index("eval") + 1


# ---------- the dump reader


def test_sqldump_reads_escapes_column_lists_and_multiline_statements(tmp_path):
    from mandacaru.src.investigate.sqldump import iter_rows

    path = tmp_path / "x.sql"
    path.write_text(
        "-- comment with a ' quote\n"
        "CREATE TABLE `t` (\n  `id` int,\n  `v` text,\n  `b` blob\n);\n"
        "INSERT INTO `t` VALUES (1,'it\\'s a \\\"test\\\"\\nline2',0x414243),(2,NULL,_binary 'z');\n"
        "INSERT INTO `t` (`id`, `v`) VALUES\n(3,'semi;colon\n''quoted'''),\n(4,'');\n")
    rows = list(iter_rows(str(path)))
    assert rows[0] == ("t", ["id", "v", "b"], [1, 'it\'s a "test"\nline2', b"ABC"])
    assert rows[1][2] == [2, None, b"z"]
    assert rows[2] == ("t", ["id", "v"], [3, "semi;colon\n'quoted'"])
    assert rows[3][2] == [4, ""]


def test_report_files(tmp_path):
    from mandacaru.src.investigate.report import make_finding, write_report

    finding = make_finding("stored_content", {"kind": "db", "table": "wp_posts", "column": "post_content", "row": 8},
                           heuristics=[{"id": "url_from_atob", "reason": "r", "weight": 4},
                                       {"id": "encoded_url_literal", "reason": "r", "weight": 3}],
                           encoded="abc", steps=["base64"], decoded="x")
    assert finding["severity"] == "high" and finding["score"] == 7
    paths = write_report(str(tmp_path), [finding], {"tool": "test"})
    doc = json.load(open(paths["json"]))
    assert doc["findings"][0]["location"]["row"] == 8
    assert "[HIGH] stored_content" in open(paths["summary"]).read()


def test_layers_never_decode_random_words_as_base64():
    from mandacaru.src.investigate.layers import decode_layers

    text = "woocommerceproductsearchwidget averylongidentifiername1234567890 " + base64.b64encode(os.urandom(64)).decode()
    assert decode_layers(text) == []
    assert sql_dump  # imported for the dump tests
    assert wpbakery("<b>x</b>").startswith("[vc_raw_js]")


def _cli():
    import importlib.util

    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "investigate", "investigate.py")
    spec = importlib.util.spec_from_file_location("investigate_cli", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_search_and_stored_write_reports(tmp_path, capsys):
    cli = _cli()
    dump = tmp_path / "site.sql"
    dump.write_text(case_dump())
    out = tmp_path / "search"
    assert cli.main(["search", "--out", str(out), "--indicator", "trivial-riscv.com", "--dump", str(dump)]) == 1
    doc = json.load(open(out / "report.json"))
    assert doc["meta"]["command"] == "search" and doc["findings"]
    assert any(f["location"].get("row") == 8 for f in doc["findings"])
    assert any(n.startswith("Not covered") for n in doc["notes"])

    out = tmp_path / "stored"
    assert cli.main(["stored", "--out", str(out), "--dump", str(dump)]) == 1
    doc = json.load(open(out / "report.json"))
    top = doc["findings"][0]
    assert top["severity"] == "high" and "trivial-riscv.com" in json.dumps(top)
    assert os.listdir(out / "evidence")
    assert "summary:" in capsys.readouterr().out


def test_cli_rejects_a_site_that_is_not_a_url():
    import pytest

    cli = _cli()
    with pytest.raises(SystemExit) as exc:
        cli.main(["fetch", "--out", "/nonexistent-never-written", "--site", "store.example"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:  # nothing to search: bad use, not a finding
        cli.main(["search", "--out", "/nonexistent-never-written", "--indicator", "trivial-riscv.com"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        cli.main(["search", "--out", "/nonexistent-never-written", "--indicator", "abc", "--dump", "x.sql"])
    assert exc.value.code == 2


def test_self_removal_through_a_variable_is_bounded():
    from mandacaru.src.investigate.heuristics import _removes_current_script

    assert _removes_current_script("var me=document.currentScript;if(me){me.remove();}")
    assert _removes_current_script("const s = document['currentScript']; s.parentNode.removeChild(s)")
    assert not _removes_current_script("var me=document.currentScript; console.log(me.src)")
    flood = "".join("x{}=document.currentScript;".format(i) for i in range(5000)) + "x4999.remove()"
    assert not _removes_current_script(flood)  # only the first 20 names are followed

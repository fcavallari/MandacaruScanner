"""Checkout script list, labels and the comparison with the previous run (pure, no browser)."""
import copy
import hashlib

STORE = "s.test"
PAGE = "https://s.test/checkout/"


def _s(url, **extra):
    """A list entry the way script_list makes it, for compare()/order() tests."""
    from urllib.parse import urlsplit

    entry = {"url": url, "host": urlsplit(url).hostname, "group": "other", "label": "unknown",
             "vendor": None, "loaded_by": "html", "after_method": False, "sha256": None}
    entry.update(extra)
    return entry


def _rec(url, initiator="parser", initiator_url=None, frame_url=PAGE):
    return {"url": url, "main_frame": True, "frame_url": frame_url, "initiator": initiator,
            "initiator_url": initiator_url, "line": 1, "column": 1}


def _sha(body):
    return hashlib.sha256(body).hexdigest()


def _list(records, bodies=(), method_from=None, store=STORE, page=PAGE):
    from mandacaru.src.scanner.checkout_scripts import script_list

    return script_list(records, list(bodies), store, page, method_from)


# --- compare ---------------------------------------------------------------------------

def test_new_gone_changed_unchanged():
    from mandacaru.src.scanner.checkout_scripts import compare

    prev = [_s("https://s.test/a.js", sha256="1" * 64),
            _s("https://s.test/b.js", sha256="2" * 64),
            _s("https://s.test/gone.js")]
    cur = [_s("https://s.test/a.js", sha256="1" * 64),
           _s("https://s.test/b.js", sha256="3" * 64),
           _s("https://s.test/new.js")]
    out, summary = compare(cur, prev)
    by_url = {e["url"]: e["change"] for e in out}
    assert by_url == {"https://s.test/a.js": "unchanged", "https://s.test/b.js": "changed",
                      "https://s.test/new.js": "new", "https://s.test/gone.js": "gone"}
    assert out[-1]["url"] == "https://s.test/gone.js"  # gone entries come after the current ones
    assert summary == {"new": 1, "changed": 1, "gone": 1, "first_check": False}


def test_changed_by_hash_same_url_without_query():
    from mandacaru.src.scanner.checkout_scripts import compare

    out, summary = compare([_s("https://s.test/a.js", sha256="b" * 64)],
                           [_s("https://s.test/a.js", sha256="a" * 64)])
    assert out[0]["change"] == "changed" and "ver_from" not in out[0]
    assert summary["changed"] == 1 and summary["new"] == 0 and summary["gone"] == 0


def test_a_missing_hash_on_either_side_is_not_a_change():
    from mandacaru.src.scanner.checkout_scripts import compare

    out, _ = compare([_s("https://s.test/a.js", sha256=None), _s("https://s.test/b.js", sha256="1" * 64)],
                     [_s("https://s.test/a.js", sha256="1" * 64), _s("https://s.test/b.js", sha256=None)])
    assert [e["change"] for e in out] == ["unchanged", "unchanged"]


def test_ver_bump_is_changed_not_new_plus_gone():
    from mandacaru.src.scanner.checkout_scripts import compare

    cur = [_s("https://s.test/wp-content/plugins/x/a.js?ver=6.4.2")]
    prev = [_s("https://s.test/wp-content/plugins/x/a.js?ver=6.4.1")]
    out, summary = compare(cur, prev)
    assert out[0]["change"] == "changed" and out[0]["ver_from"] == "6.4.1" and out[0]["ver_to"] == "6.4.2"
    assert summary["gone"] == 0 and summary["new"] == 0 and len(out) == 1


def test_a_changed_query_other_than_ver_is_changed_without_ver_fields():
    from mandacaru.src.scanner.checkout_scripts import compare

    out, summary = compare([_s("https://s.test/a.js?ver=1&x=2")], [_s("https://s.test/a.js?ver=1&x=3")])
    assert out[0]["change"] == "changed" and "ver_from" not in out[0] and "ver_to" not in out[0]
    out, _ = compare([_s("https://s.test/a.js?ver=2&x=2")], [_s("https://s.test/a.js?ver=1&x=3")])
    assert out[0]["change"] == "changed" and "ver_from" not in out[0]  # ver is not the only difference
    assert summary["changed"] == 1


def test_a_query_change_is_changed_even_with_the_same_hash():
    from mandacaru.src.scanner.checkout_scripts import compare

    out, _ = compare([_s("https://s.test/a.js?ver=2", sha256="1" * 64)],
                     [_s("https://s.test/a.js?ver=1", sha256="1" * 64)])
    assert out[0]["change"] == "changed"


def test_a_different_path_or_host_is_new_plus_gone_never_paired():
    from mandacaru.src.scanner.checkout_scripts import compare

    cur = [_s("https://s.test/a-v2.js", sha256="1" * 64), _s("https://cdn.test/a.js", sha256="1" * 64)]
    prev = [_s("https://s.test/a.js", sha256="1" * 64)]
    out, summary = compare(cur, prev)
    assert [e["change"] for e in out] == ["new", "new", "gone"]
    assert summary == {"new": 2, "changed": 0, "gone": 1, "first_check": False}


def test_first_check_marks_nothing_new():
    from mandacaru.src.scanner.checkout_scripts import compare

    out, summary = compare([_s("https://a.test/x.js")], None)
    assert out[0]["change"] == "first" and summary["first_check"] is True
    assert summary["new"] == 0 and summary["changed"] == 0 and summary["gone"] == 0


def test_a_previous_that_is_not_a_list_of_dicts_is_a_first_check():
    from mandacaru.src.scanner.checkout_scripts import compare

    for bad in ("junk", {"url": "x"}, ["https://a.test/x.js"], [{"url": "https://a.test/x.js"}, 3], 7):
        out, summary = compare([_s("https://a.test/x.js")], bad)
        assert out[0]["change"] == "first" and summary["first_check"] is True, bad
    # an empty previous list is a real previous run that had no scripts
    out, summary = compare([_s("https://a.test/x.js")], [])
    assert out[0]["change"] == "new" and summary["first_check"] is False


def test_compare_does_not_mutate_its_inputs():
    from mandacaru.src.scanner.checkout_scripts import compare

    cur = [_s("https://s.test/a.js?ver=2"), _s("https://s.test/new.js")]
    prev = [_s("https://s.test/a.js?ver=1"), _s("https://s.test/gone.js", change="new", finding=True)]
    cur_before, prev_before = copy.deepcopy(cur), copy.deepcopy(prev)
    out, _ = compare(cur, prev)
    assert cur == cur_before and prev == prev_before
    assert all(o is not c for o in out for c in cur + prev)  # new dicts
    gone = out[-1]
    assert gone["change"] == "gone" and "finding" not in gone  # stale flags from the old run don't carry over
    compare(cur, None)
    assert cur == cur_before


def test_a_second_script_on_the_same_path_is_new_not_dropped():
    from mandacaru.src.scanner.checkout_scripts import compare

    prev = [_s("https://s.test/x.php?f=ok.js")]
    cur = [_s("https://s.test/x.php?f=ok.js"), _s("https://s.test/x.php?f=evil.js")]
    out, summary = compare(cur, prev)
    assert [(e["url"], e["change"]) for e in out] == [("https://s.test/x.php?f=ok.js", "unchanged"),
                                                       ("https://s.test/x.php?f=evil.js", "new")]
    assert summary == {"new": 1, "changed": 0, "gone": 0, "first_check": False}
    # and in the other order the exact match still wins the pairing
    out, _ = compare(list(reversed(cur)), prev)
    assert [e["change"] for e in out] == ["new", "unchanged"]


def test_two_current_entries_against_one_previous_on_a_path_give_unchanged_plus_new():
    from mandacaru.src.scanner.checkout_scripts import compare

    out, summary = compare([_s("https://s.test/g.js?id=1"), _s("https://s.test/g.js?id=2")],
                           [_s("https://s.test/g.js?id=2")])
    assert [(e["url"], e["change"]) for e in out] == [("https://s.test/g.js?id=1", "new"),
                                                       ("https://s.test/g.js?id=2", "unchanged")]
    assert summary["gone"] == 0


def test_unpaired_entries_without_an_exact_match_pair_in_list_order():
    from mandacaru.src.scanner.checkout_scripts import compare

    out, summary = compare([_s("https://s.test/g.js?id=1"), _s("https://s.test/g.js?id=2")],
                           [_s("https://s.test/g.js?id=7"), _s("https://s.test/g.js?id=8"), _s("https://s.test/g.js?id=9")])
    assert [e["change"] for e in out] == ["changed", "changed", "gone"]
    assert out[2]["url"] == "https://s.test/g.js?id=9"
    assert summary == {"new": 0, "changed": 2, "gone": 1, "first_check": False}


def test_a_previous_entry_marked_gone_is_ignored():
    from mandacaru.src.scanner.checkout_scripts import compare

    prev = [_s("https://s.test/a.js"), _s("https://s.test/old.js", change="gone")]
    out, summary = compare([_s("https://s.test/a.js")], prev)
    assert [e["change"] for e in out] == ["unchanged"] and summary["gone"] == 0
    # it doesn't pair with a current entry either: the script is new (and a.js is gone)
    out, summary = compare([_s("https://s.test/old.js")], prev)
    assert [(e["url"], e["change"]) for e in out] == [("https://s.test/old.js", "new"), ("https://s.test/a.js", "gone")]
    assert summary["new"] == 1 and summary["gone"] == 1


# --- order -----------------------------------------------------------------------------

def test_order_other_before_own_then_finding_new_unknown_rest():
    from mandacaru.src.scanner.checkout_scripts import order

    entries = [
        _s("https://s.test/own-rest.js", group="own", label="own", change="unchanged"),
        _s("https://s.test/own-finding.js", group="own", label="own", change="unchanged", finding=True),
        _s("https://o.test/rest.js", label="vendor", change="unchanged"),
        _s("https://o.test/unknown.js", label="unknown", change="unchanged"),
        _s("https://o.test/new.js", label="vendor", change="new"),
        _s("https://o.test/finding.js", label="vendor", change="unchanged", finding=True),
        _s("https://o.test/gone.js", label="vendor", change="gone"),
        _s("https://o.test/changed.js", label="provider", change="changed"),
    ]
    before = list(entries)
    out = order(entries)
    assert [e["url"].rsplit("/", 1)[1] for e in out] == [
        "finding.js", "new.js", "gone.js", "changed.js", "unknown.js", "rest.js",  # other
        "own-finding.js", "own-rest.js"]  # own
    assert entries == before and out is not entries  # input untouched


def test_order_is_stable_and_works_without_a_change_field():
    from mandacaru.src.scanner.checkout_scripts import order

    entries = [_s("https://o.test/%d.js" % i, label="vendor") for i in range(5)]
    assert [e["url"] for e in order(entries)] == [e["url"] for e in entries]


# --- script_list -----------------------------------------------------------------------

def test_labels_and_inline_left_out():
    recs = [
        _rec("https://s.test/own.js"),
        _rec("https://js.stripe.com/v3/"),
        _rec("https://static.hotjar.com/c/hotjar.js"),
        _rec("https://evil.test/skim.js"),
        _rec("https://www.s.test/www.js"),
        {"url": "data:text/javascript,alert(1)", "initiator": "script", "initiator_url": None},
        "not a record",
    ]
    out, left_out = _list(recs)
    by_host = {e["host"]: e for e in out}
    assert left_out == 0 and len(out) == 5  # the data: script is not listed
    assert (by_host["s.test"]["group"], by_host["s.test"]["label"], by_host["s.test"]["vendor"]) == ("own", "own", None)
    assert by_host["www.s.test"]["group"] == "own" and by_host["www.s.test"]["label"] == "own"
    stripe = by_host["js.stripe.com"]
    assert (stripe["group"], stripe["label"], stripe["vendor"]) == ("other", "provider", None)
    hotjar = by_host["static.hotjar.com"]
    assert (hotjar["group"], hotjar["label"], hotjar["vendor"]) == ("other", "vendor", "Hotjar")
    evil = by_host["evil.test"]
    assert (evil["group"], evil["label"], evil["vendor"]) == ("other", "unknown", None)


def test_a_provider_or_vendor_label_beats_own():
    # store on a payment provider's registrable domain: the provider label still wins
    out, _ = _list([_rec("https://shop.wordpress.com/x.js")], store="shop.wordpress.com", page="https://shop.wordpress.com/")
    assert out[0]["group"] == "own" and out[0]["label"] == "provider"


def test_wordpress_com_platform_scripts_are_labelled_by_exact_host():
    """WordPress.com's own platform scripts on a hosted store: a label only (never a provider, and
    not a KNOWN_VENDORS entry, which code_origin uses to excuse card reads)."""
    from mandacaru.src.scanner.code_origin import KNOWN_VENDORS

    urls = ["https://s0.wp.com/wp-content/js/bilmur.min.js", "https://stats.wp.com/e-202650.js",
            "https://pixel.wp.com/t.gif", "https://blackbox-api.wp.com/v1/x.js", "https://evil.wp.com/x.js"]
    out, _ = _list([_rec(u) for u in urls], store="shop.example", page="https://shop.example/")
    assert [(e["group"], e["label"], e["vendor"]) for e in out] == [("other", "vendor", "WordPress.com")] * 4 + [
        ("other", "unknown", None)]
    assert "wp.com" not in KNOWN_VENDORS


def test_loaded_by():
    recs = [
        _rec("https://s.test/a.js", initiator="parser", initiator_url=PAGE),
        _rec("https://o.test/b.js", initiator="script", initiator_url="https://o.test/loader.js"),
        _rec("https://o.test/c.js", initiator="script", initiator_url=PAGE),
        _rec("https://o.test/d.js", initiator="script", initiator_url=PAGE + "#frag"),
        _rec("https://o.test/e.js", initiator="script", initiator_url=None),
        _rec("https://o.test/f.js", initiator="script", initiator_url="wc-checkout-js-extra"),
        _rec("https://o.test/g.js", initiator="script", initiator_url="data:text/javascript,1"),
    ]
    out, _ = _list(recs)
    assert [e["loaded_by"] for e in out] == ["html", "https://o.test/loader.js", "inline", "inline", "inline",
                                             "inline", "inline"]


def test_sha256_comes_from_the_body_with_the_same_url():
    body = b"var x=1;"
    out, _ = _list([_rec("https://s.test/a.js"), _rec("https://s.test/nobody.js")],
                   bodies=[("https://s.test/a.js", body), ("https://s.test/other.js", b"zzz")])
    assert out[0]["sha256"] == _sha(body)
    assert out[1]["sha256"] is None


def test_different_queries_on_one_path_are_separate_entries():
    recs = [_rec("https://s.test/x.php?f=ok.js"), _rec("https://s.test/x.php?f=evil.js"),
            _rec("https://www.googletagmanager.com/gtag/js?id=G-1"), _rec("https://www.googletagmanager.com/gtag/js?id=G-2")]
    out, left_out = _list(recs)
    assert [e["url"] for e in out] == [r["url"] for r in recs] and left_out == 0


def test_an_exact_duplicate_url_is_listed_once():
    recs = [_rec("https://s.test/a.js?ver=1"), _rec("https://s.test/b.js"), _rec("https://s.test/a.js?ver=1")]
    out, left_out = _list(recs)
    assert [e["url"] for e in out] == ["https://s.test/a.js?ver=1", "https://s.test/b.js"]
    assert left_out == 0  # a dropped duplicate is not "left out past the cap"


def test_exact_duplicates_are_dropped_before_the_cap():
    from mandacaru.src.scanner.checkout_scripts import MAX_SCRIPTS

    recs = [_rec("https://o.test/same.js")] * (MAX_SCRIPTS + 20)
    out, left_out = _list(recs)
    assert len(out) == 1 and left_out == 0


def test_cap_300_and_count():
    from mandacaru.src.scanner.checkout_scripts import MAX_SCRIPTS

    assert MAX_SCRIPTS == 300
    recs = [_rec("https://o.test/%d.js" % i) for i in range(MAX_SCRIPTS + 7)]
    out, left_out = _list(recs)
    assert len(out) == 300 and left_out == 7
    assert out[0]["url"] == "https://o.test/0.js" and out[-1]["url"] == "https://o.test/299.js"


def test_url_is_cut_to_300():
    out, _ = _list([_rec("https://o.test/" + "a" * 500 + ".js")])
    assert len(out[0]["url"]) <= 300


def test_after_method_flag():
    recs = [_rec("https://o.test/%d.js" % i) for i in range(4)]
    out, _ = _list(recs, method_from=2)
    assert [e["after_method"] for e in out] == [False, False, True, True]
    out, _ = _list(recs, method_from=None)
    assert [e["after_method"] for e in out] == [False] * 4
    out, _ = _list(recs, method_from=0)
    assert all(e["after_method"] for e in out)


def test_after_method_uses_the_index_in_records_not_in_the_list():
    # an inline/data: record and a duplicate sit before the method click; indexes still count them
    recs = [{"url": "data:,x"}, _rec("https://o.test/a.js"), _rec("https://o.test/a.js"), _rec("https://o.test/b.js")]
    out, _ = _list(recs, method_from=3)
    assert [(e["url"], e["after_method"]) for e in out] == [("https://o.test/a.js", False), ("https://o.test/b.js", True)]


def test_script_list_does_not_mutate_its_inputs():
    recs = [_rec("https://o.test/a.js")]
    bodies = [("https://o.test/a.js", b"x")]
    before = copy.deepcopy(recs)
    _list(recs, bodies)
    assert recs == before and bodies == [("https://o.test/a.js", b"x")]


def test_script_list_then_compare_round_trip():
    from mandacaru.src.scanner.checkout_scripts import compare

    prev, _ = _list([_rec("https://o.test/a.js?ver=1")], bodies=[("https://o.test/a.js?ver=1", b"1")])
    cur, _ = _list([_rec("https://o.test/a.js?ver=2")], bodies=[("https://o.test/a.js?ver=2", b"2")])
    out, summary = compare(cur, prev)
    assert out[0]["change"] == "changed" and (out[0]["ver_from"], out[0]["ver_to"]) == ("1", "2")
    assert summary["changed"] == 1

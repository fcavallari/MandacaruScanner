"""engine._scanner_marks: which kept bodies, by hash, get which scanner marks (pure, no browser).

The Scripts tab's scanner-finding and obfuscation filters, its sort order and its common-group
exemption read exactly these strings, so a wrong hash key or a dropped branch would fold a
flagged body away with the ordinary code. Mark order is insertion order, and it is observable
(it is stored as the capture's list), so the dicts are compared whole."""

STAGE = "a" * 64
LOADED = "b" * 64
INJECTOR = "c" * 64
INLINE = "d" * 64
PLAIN = "e" * 64
DOC = "f" * 64


def _marks(yara=(), stages=(), injections=()):
    from mandacaru.src.scanner.engine import _scanner_marks

    return _scanner_marks(list(yara), list(stages), list(injections))


def _injection(kind, markers=(), body_markers=(), body_sha256=None, initiator_sha256=None):
    """An entry shaped as script_trace.find_injections makes it (only the fields marks read differ)."""
    return {"requested_url": "https://cdn.example/x.js", "initiator_kind": kind,
            "initiator_url": "https://shop.example/" if kind == "inline" else "https://shop.example/a.js",
            "block": None, "markers": list(markers), "body_markers": list(body_markers), "context": None,
            "body_sha256": body_sha256, "initiator_sha256": initiator_sha256}


def test_nothing_found_marks_nothing():
    assert _marks() == {}


def test_a_runtime_stage_with_markers_is_runtime_code_and_names_each_marker():
    stage = {"sha256": STAGE, "markers": ["string_array_rotation", "hex_identifier_density"]}
    assert _marks(stages=[stage]) == {
        STAGE: ["runtime_code", "obfuscator:string_array_rotation", "obfuscator:hex_identifier_density"]}


def test_a_stage_without_markers_or_without_a_kept_body_is_not_marked():
    # No markers: plain runtime code. An oversized stage has markers [] and sha256 None, and a stage
    # with markers but no kept body has nothing to put a mark on.
    stages = [{"sha256": PLAIN, "markers": []}, {"sha256": None, "markers": []},
              {"sha256": None, "markers": ["string_array_rotation"]}]
    assert _marks(stages=stages) == {}


def test_an_injection_marks_the_obfuscated_script_it_loaded():
    inj = _injection("inline", body_markers=["string_array_rotation"], body_sha256=LOADED)
    assert _marks(injections=[inj]) == {LOADED: ["injection", "obfuscator:string_array_rotation"]}


def test_an_obfuscated_injector_file_is_marked_on_its_own_body():
    inj = _injection("script", markers=["hex_identifier_density"], initiator_sha256=INJECTOR)
    assert _marks(injections=[inj]) == {INJECTOR: ["injection", "obfuscator:hex_identifier_density"]}


def test_injector_and_loaded_script_are_each_marked_by_their_own_markers():
    inj = _injection("script", markers=["hex_identifier_density"], body_markers=["string_array_rotation"],
                     body_sha256=LOADED, initiator_sha256=INJECTOR)
    assert _marks(injections=[inj]) == {
        LOADED: ["injection", "obfuscator:string_array_rotation"],
        INJECTOR: ["injection", "obfuscator:hex_identifier_density"],
    }


def test_an_inline_injector_gets_no_mark_even_with_markers():
    # Only a file initiator ("script") is marked; find_injections gives an inline initiator no
    # initiator_sha256, and even one carrying a hash is passed over by the kind check.
    assert _marks(injections=[_injection("inline", markers=["string_array_rotation"])]) == {}
    assert _marks(injections=[_injection("inline", markers=["string_array_rotation"],
                                         initiator_sha256=INLINE)]) == {}


def test_plain_injections_are_not_marked():
    # A plain loader fetching a plain script; and markers whose body wasn't kept (no hash).
    injections = [_injection("script", body_sha256=LOADED, initiator_sha256=INJECTOR),
                  _injection("script", markers=["hex_identifier_density"]),
                  _injection("inline", body_markers=["string_array_rotation"])]
    assert _marks(injections=injections) == {}


def test_a_yara_match_marks_the_buffer_it_matched_and_one_without_a_hash_marks_nothing():
    yara = [{"rule": "Test_Rule_One", "sha256": DOC, "source": "served"},
            {"rule": "Test_Rule_Two", "sha256": None, "source": "frame"},
            {"rule": "Test_Rule_Three", "source": "page"}]
    assert _marks(yara=yara) == {DOC: ["yara:Test_Rule_One"]}


def test_duplicate_marks_collapse_and_every_source_adds_to_one_hash_in_order():
    # One body matched by the same rule twice, seen as a stage twice and loaded by two injections:
    # each mark once, yara first, then runtime_code, then the injection's own (already-present
    # obfuscator marks are not repeated).
    yara = [{"rule": "Test_Rule_One", "sha256": STAGE}, {"rule": "Test_Rule_One", "sha256": STAGE}]
    stages = [{"sha256": STAGE, "markers": ["string_array_rotation"]},
              {"sha256": STAGE, "markers": ["string_array_rotation"]}]
    injections = [_injection("inline", body_markers=["string_array_rotation", "hex_identifier_density"],
                             body_sha256=STAGE),
                  _injection("script", markers=["string_array_rotation"], initiator_sha256=STAGE)]
    assert _marks(yara=yara, stages=stages, injections=injections) == {STAGE: [
        "yara:Test_Rule_One", "runtime_code", "obfuscator:string_array_rotation", "injection",
        "obfuscator:hex_identifier_density"]}

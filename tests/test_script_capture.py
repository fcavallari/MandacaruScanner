"""What a load keeps of the scripts it saw (script_capture.py), and the collector's record of
what it cut and did not keep. No browser: fake responses and hand-built pieces."""
import hashlib
import json

import pytest


class _Req:
    resource_type = "script"


class _Frame:
    def __init__(self, url):
        self.url = url


class _Resp:
    """A Playwright script response: status 200, a body, optional headers and frame."""

    def __init__(self, url, body=b"", headers=None, frame_url="https://shop.test/", fail=False):
        self.url, self.status, self._body, self._fail = url, 200, body, fail
        self.headers = headers or {}
        self.request = _Req()
        self.frame = _Frame(frame_url)

    async def body(self):
        if self._fail:
            raise RuntimeError("Response body is unavailable for redirect responses")
        return self._body


def _sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.mark.asyncio
async def test_a_3_mb_script_is_kept_as_2_000_000_bytes_with_its_original_length():
    from mandacaru.src.scanner.script_capture import build_load_captures
    from mandacaru.src.scanner.yara_scan import ScriptCollector

    body = b"var a = 1;\n" * 300_000 + b"/*end*/"  # 3 000 007 bytes
    body = body[:3_000_000]
    c = ScriptCollector()
    c._on_response(_Resp("https://cdn.test/big.js", body, frame_url="https://shop.test/p"))
    await c.drain()
    assert [len(b) for _u, b in c.scripts] == [2_000_000] and c.dropped == 0
    captures = build_load_captures("https://shop.test/p", collector=c)
    [script] = captures.scripts
    assert script.kind == "external" and script.url == "https://cdn.test/big.js"
    assert len(script.body) == 2_000_000 and script.cut_from == 3_000_000
    assert script.sha256 == _sha(body[:2_000_000])  # the bytes as kept
    assert script.page_url == "https://shop.test/p" and script.frame_url == "https://shop.test/p"
    assert script.scanner_marks == [] and captures.not_kept == []


@pytest.mark.asyncio
async def test_the_61st_script_of_a_load_is_listed_as_not_kept_for_the_page_cap():
    from mandacaru.src.scanner.script_capture import build_load_captures
    from mandacaru.src.scanner.yara_scan import MAX_SCRIPTS, ScriptCollector

    assert MAX_SCRIPTS == 60
    c = ScriptCollector()
    for i in range(61):
        c._on_response(_Resp(f"https://cdn.test/{i}.js", b"var x=%d;" % i))
    await c.drain()
    assert len(c.scripts) == 60 and c.dropped == 1  # the count the scan already reported is unchanged
    captures = build_load_captures("https://shop.test/", collector=c)
    assert len(captures.scripts) == 60 and all(s.cut_from is None for s in captures.scripts)
    [entry] = captures.not_kept
    assert (entry.kind, entry.reason, entry.url) == ("external", "page_cap", "https://cdn.test/60.js")
    assert entry.page_url == "https://shop.test/"


@pytest.mark.asyncio
async def test_each_script_the_collector_drops_is_named_with_its_reason():
    from mandacaru.src.scanner.yara_scan import MAX_BUFFER_BYTES, MAX_TOTAL_BYTES, ScriptCollector

    c = ScriptCollector()
    huge = str(MAX_BUFFER_BYTES * 4 + 1)
    c._on_response(_Resp("https://cdn.test/huge.js", b"", headers={"content-length": huge}))
    c._on_response(_Resp("https://cdn.test/gone.js", fail=True))
    await c.drain()
    c.total = MAX_TOTAL_BYTES  # the load's byte budget is spent
    c._on_response(_Resp("https://cdn.test/late.js", b"var late = 1;"))
    await c.drain()
    got = [(e.url, e.reason, e.size) for e in c.not_kept.entries]
    assert got == [("https://cdn.test/huge.js", "too_large", MAX_BUFFER_BYTES * 4 + 1),
                   ("https://cdn.test/gone.js", "body_unavailable", None),
                   ("https://cdn.test/late.js", "byte_budget", 13)]
    # an unreadable body was never counted as dropped, and still isn't
    assert c.dropped == 2 and c.scripts == []


def test_a_survey_load_keeps_each_served_inline_block_with_its_position_and_the_document():
    from mandacaru.src.scanner.code_origin import served_block_positions
    from mandacaru.src.scanner.script_capture import build_load_captures

    served = (b"<html><head><script>var a = 1;</script></head>\r\n<body>\n"
              b"<p>x</p><script>var b = 2;</script>\n"
              b"<script type='text/javascript'>\r\nvar c = 3;\r\n</script></body></html>")
    page = "https://shop.test/"
    captures = build_load_captures(page, served_html=served, document=(page, served, None))
    inline = [s for s in captures.scripts if s.kind == "inline"]
    assert [s.body for s in inline] == [b"var a = 1;", b"var b = 2;", b"\nvar c = 3;\n"]  # as the browser runs them
    assert [s.position for s in inline] == [{"line": 0, "column": 20, "index": 0},
                                            {"line": 2, "column": 16, "index": 1},
                                            {"line": 3, "column": 31, "index": 2}]
    for s in inline:  # the same hash and start as the browser's own record of the block
        assert s.sha256 == _sha(s.body) and (s.position["line"], s.position["column"]) in served_block_positions(served)[s.sha256]
        assert s.page_url == page and s.url is None
    [document] = [s for s in captures.scripts if s.kind == "document"]
    assert document.body is served and document.sha256 == _sha(served) and document.url == page
    assert len(captures.scripts) == 4 and captures.not_kept == []


def test_a_cut_document_records_its_original_length():
    from mandacaru.src.scanner.script_capture import build_load_captures

    page = "https://shop.test/"
    captures = build_load_captures(page, document=(page, b"<html>" + b"x" * 10, 3_000_000))
    [document] = captures.scripts
    assert document.kind == "document" and document.cut_from == 3_000_000


@pytest.mark.asyncio
async def test_a_3_mb_document_is_kept_as_2_000_000_bytes_with_its_original_length():
    """The engine's side: a served body keeps its length before the cap, and a rendered DOM is cut here."""
    from mandacaru.src.scanner.engine import _document_capture, _served_body

    class Served:
        headers = {"content-type": "text/html"}

        async def body(self):
            return b"<html>" + b"x" * (3_000_000 - 6)

    served, length = await _served_body(Served())
    assert len(served) == 2_000_000 and length == 3_000_000
    assert _document_capture("https://shop.test/", served, length) == ("https://shop.test/", served, 3_000_000)
    url, body, cut_from = _document_capture("https://shop.test/", b"d" * 3_000_000)  # a rendered DOM
    assert len(body) == 2_000_000 and cut_from == 3_000_000
    assert _document_capture("https://shop.test/", b"<html></html>")[2] is None


def test_runtime_code_is_kept_with_its_caller_and_data_url_and_an_unread_stage_is_not():
    from mandacaru.src.scanner.eval_capture import EvalCapture, Stage
    from mandacaru.src.scanner.script_capture import NotKept, build_load_captures

    evals = EvalCapture()
    evals.stages = [
        Stage(source=b"return 1", caller_url="https://shop.test/app.js", caller_line=3),
        Stage(source=b"x" * 10, caller_url="", caller_line=None, url="data:text/javascript,x", cut_from=400_000),
        Stage(source=b"", caller_url="https://shop.test/app.js", caller_line=9, oversized=True, length=3_000_000),
    ]
    evals.not_kept.add(NotKept(kind="runtime", reason="too_large", caller="https://shop.test/app.js", size=3_000_000))
    captures = build_load_captures("https://shop.test/", evals=evals)
    assert [(s.kind, s.body, s.caller, s.url, s.cut_from) for s in captures.scripts] == [
        ("runtime", b"return 1", "https://shop.test/app.js", None, None),
        ("runtime", b"x" * 10, None, "data:text/javascript,x", 400_000),
    ]  # the oversized stage was never read: no body, only its not-kept entry
    assert [(e.kind, e.reason, e.size) for e in captures.not_kept] == [("runtime", "too_large", 3_000_000)]
    assert captures.not_kept[0].page_url == "https://shop.test/"


def test_not_kept_entries_stop_at_200_per_load_and_the_rest_are_counted():
    from mandacaru.src.scanner.eval_capture import EvalCapture
    from mandacaru.src.scanner.script_capture import MAX_NOT_KEPT, NotKept, build_load_captures
    from mandacaru.src.scanner.yara_scan import ScriptCollector

    assert MAX_NOT_KEPT == 200
    c, evals = ScriptCollector(), EvalCapture()
    for i in range(250):
        c.not_kept.add(NotKept(kind="external", reason="page_cap", url=f"https://cdn.test/{i}.js"))
    for i in range(150):
        evals.not_kept.add(NotKept(kind="runtime", reason="stage_budget", caller=f"https://shop.test/{i}.js"))
    assert len(c.not_kept.entries) == 200 and c.not_kept.more == 50
    captures = build_load_captures("https://shop.test/", collector=c, evals=evals)
    assert len(captures.not_kept) == 200 and captures.not_kept_more == 50 + 150
    assert captures.not_kept[-1].url == "https://cdn.test/199.js"


def test_the_builder_works_from_whatever_a_cut_short_load_has():
    from mandacaru.src.scanner.script_capture import build_load_captures

    captures = build_load_captures("https://shop.test/")
    assert captures.scripts == [] and captures.not_kept == [] and captures.not_kept_more == 0


def test_captures_on_a_result_are_never_serialized():
    from mandacaru.src.scanner.models import ScanResult
    from mandacaru.src.scanner.script_capture import build_load_captures

    page = "https://shop.test/"
    result = ScanResult(target_url=page)
    result._script_captures = build_load_captures(page, document=(page, b"<html>MANDACARU_TEST_BODY</html>", None))
    assert result._script_captures.scripts[0].body == b"<html>MANDACARU_TEST_BODY</html>"
    dumped = result.model_dump()
    assert "_script_captures" not in dumped and "script_captures" not in dumped
    assert "MANDACARU_TEST_BODY" not in json.dumps(result.model_dump(mode="json")) + result.model_dump_json()
    assert "MANDACARU_TEST_BODY" not in repr(result._script_captures)  # a log line never carries a body

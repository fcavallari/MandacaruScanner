"""Page source kept for researchers: what is written next to a load's screenshot, what counts
as a threat worth keeping it for, and the pruning of the rest."""
import json
import os


def test_write_saves_served_rendered_and_frames_as_plain_text(tmp_path):
    from mandacaru.src.scanner.page_source import SOURCE_DIR, write_page_source

    shot_dir = tmp_path / "pages" / "0" / "default"
    rel = write_page_source(str(tmp_path), str(shot_dir),
                            served=("https://a.example/", b"<html>served</html>"),
                            rendered=("https://a.example/", "<html>rendered<script>x()</script></html>"),
                            frames=[("https://ads.example/f", "<html>frame</html>")])
    assert rel == os.path.join("pages", "0", "default", SOURCE_DIR)
    folder = tmp_path / rel
    # Never an .html name: opened from disk it must not run the page's scripts.
    assert sorted(os.listdir(folder)) == ["frame-01.html.txt", "index.json", "rendered.html.txt", "served.html.txt"]
    assert (folder / "served.html.txt").read_bytes() == b"<html>served</html>"
    assert (folder / "rendered.html.txt").read_text() == "<html>rendered<script>x()</script></html>"
    index = json.loads((folder / "index.json").read_text())
    kinds = [(f["kind"], f["file"], f["url"], f["truncated"]) for f in index["files"]]
    assert kinds == [("served", "served.html.txt", "https://a.example/", False),
                     ("rendered", "rendered.html.txt", "https://a.example/", False),
                     ("frame", "frame-01.html.txt", "https://ads.example/f", False)]
    assert all(len(f["sha256"]) == 64 and f["bytes"] > 0 for f in index["files"])


def test_write_skips_missing_parts_and_returns_none_when_nothing_to_keep(tmp_path):
    from mandacaru.src.scanner.page_source import write_page_source

    rel = write_page_source(str(tmp_path), str(tmp_path / "screenshots"), served=None,
                            rendered=("https://a.example/", "<p>x</p>"), frames=[])
    assert sorted(os.listdir(tmp_path / rel)) == ["index.json", "rendered.html.txt"]
    assert write_page_source(str(tmp_path), str(tmp_path / "empty"), served=None, rendered=None, frames=[]) is None
    assert not (tmp_path / "empty" / "source").exists()


def test_write_caps_each_file_and_the_total(tmp_path, monkeypatch):
    from mandacaru.src.scanner import page_source

    monkeypatch.setattr(page_source, "MAX_FILE_BYTES", 10)
    monkeypatch.setattr(page_source, "MAX_TOTAL_BYTES", 25)
    rel = page_source.write_page_source(
        str(tmp_path), str(tmp_path / "s"), served=("u", b"a" * 30), rendered=("u", "b" * 8),
        frames=[("f1", "c" * 30), ("f2", "d" * 5)])
    folder = tmp_path / rel
    index = json.loads((folder / "index.json").read_text())
    by_kind = {(f["kind"], f["file"]): f for f in index["files"]}
    assert (folder / "served.html.txt").read_bytes() == b"a" * 10
    assert by_kind[("served", "served.html.txt")]["truncated"] is True
    assert by_kind[("rendered", "rendered.html.txt")]["truncated"] is False
    assert (folder / "frame-01.html.txt").read_bytes() == b"c" * 7  # what was left of the 25
    assert not (folder / "frame-02.html.txt").exists()
    assert index["dropped"] == 1


def test_a_served_body_cut_upstream_reads_as_truncated(tmp_path):
    from mandacaru.src.scanner.page_source import write_page_source
    from mandacaru.src.scanner.yara_scan import MAX_BUFFER_BYTES

    rel = write_page_source(str(tmp_path), str(tmp_path / "s"), served=("u", b"a" * MAX_BUFFER_BYTES),
                            rendered=None, frames=[])
    [entry] = json.loads((tmp_path / rel / "index.json").read_text())["files"]
    assert entry["truncated"] is True and entry["bytes"] == MAX_BUFFER_BYTES


def test_write_clears_an_earlier_attempt(tmp_path):
    from mandacaru.src.scanner.page_source import write_page_source

    shot_dir = str(tmp_path / "screenshots")
    write_page_source(str(tmp_path), shot_dir, served=None, rendered=("u", "x"),
                      frames=[("f", "1"), ("g", "2")])
    rel = write_page_source(str(tmp_path), shot_dir, served=None, rendered=("u", "y"), frames=[])
    assert sorted(os.listdir(tmp_path / rel)) == ["index.json", "rendered.html.txt"]  # a redelivered job


def test_frame_urls_are_capped(tmp_path):
    from mandacaru.src.scanner.page_source import MAX_URL_CHARS, write_page_source

    rel = write_page_source(str(tmp_path), str(tmp_path / "s"), served=None,
                            rendered=("https://a.example/" + "x" * 5000, "<p>"), frames=[])
    [entry] = json.loads((tmp_path / rel / "index.json").read_text())["files"]
    assert len(entry["url"]) == MAX_URL_CHARS


def test_is_threat_by_score_or_any_yara_match():
    from mandacaru.src.scanner.models import RedirectHop, ScanResult
    from mandacaru.src.scanner.page_source import is_threat

    plain = ScanResult(target_url="https://a.example/")
    plain.malicious_score = 0.39
    assert is_threat(plain) is False
    plain.malicious_score = 0.4
    assert is_threat(plain) is True
    low_yara = ScanResult(target_url="https://a.example/")
    low_yara.malicious_score = 0.1
    low_yara.hops = [RedirectHop(url="https://a.example/", mechanism="yara_match", evidence="{}")]
    assert is_threat(low_yara) is True


def test_sources_in_report_walks_finding_details():
    from mandacaru.src.scanner.page_source import sources_in

    report = {
        "blocks": [{"findings": [{"details": {"sources": ["pages/0/default/source", "pages/1/googlebot/source"]}},
                                 {"details": {"screenshots": ["x.png"]}}]}],
        "checkout": {"findings": [{"details": {"sources": ["pages/6/checkout/source"]}}]},
        "checked": {"pages": [{"loads": [{"screenshot": "pages/2/default/landing_1.png"}]}]},
    }
    assert sources_in(report) == {"pages/0/default/source", "pages/1/googlebot/source", "pages/6/checkout/source"}


def test_prune_removes_every_source_folder_not_kept(tmp_path):
    from mandacaru.src.scanner.page_source import prune_page_sources, write_page_source

    keep = write_page_source(str(tmp_path), str(tmp_path / "pages" / "0" / "default"), served=None,
                             rendered=("u", "x"), frames=[])
    drop = write_page_source(str(tmp_path), str(tmp_path / "pages" / "1" / "default"), served=None,
                             rendered=("u", "y"), frames=[])
    (tmp_path / "pages" / "1" / "default" / "landing_1.png").write_bytes(b"png")
    prune_page_sources(str(tmp_path), {keep})
    assert (tmp_path / keep / "rendered.html.txt").exists()
    assert not (tmp_path / drop).exists()
    assert (tmp_path / "pages" / "1" / "default" / "landing_1.png").exists()  # screenshots stay
    prune_page_sources(str(tmp_path), set())
    assert not (tmp_path / keep).exists()

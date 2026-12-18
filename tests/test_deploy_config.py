"""The droplet's routing: which paths the dashboard password guards, and the proxy's network."""
import os
import re

import pytest

DEPLOY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy")


def _strip_comments(text):
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def _blocks(text):
    """Top-level `head {` ... `}` blocks of a Caddyfile, as (head, body). A block opens on a
    line ending in `{` and closes on a line that is `}`; placeholders such as `{$DOMAIN}`
    close on their own line and don't count."""
    out, depth, head, body = [], 0, None, []
    for line in text.splitlines():
        s = line.strip()
        if s.endswith("{"):
            if depth == 0:
                head, body = s[:-1].strip(), []
            else:
                body.append(line)
            depth += 1
        elif s == "}":
            depth -= 1
            if depth == 0:
                out.append((head, "\n".join(body)))
            else:
                body.append(line)
        elif depth > 0:
            body.append(line)
    return out


def _site(head):
    text = _strip_comments(open(os.path.join(DEPLOY, "Caddyfile")).read())
    for h, body in _blocks(text):
        if h == head:
            return body
    raise AssertionError("no site block " + head)


def _handles(site_body):
    """{matcher: body} for each handle / handle_path block of a site, plus "" for site-level text."""
    handles, level = {}, site_body
    for head, body in _blocks(site_body):
        m = re.match(r"(handle_path|handle)\s*(\S*)$", head)
        if m:
            handles[m.group(2) or "*"] = body
        level = level.replace(body, "")
    handles[""] = level
    return handles


def test_the_dashboard_password_guards_only_the_dashboard_and_its_api():
    handles = _handles(_site("{$DOMAIN}"))
    assert "basic_auth" in handles["/api/*"]
    assert "basic_auth" in handles["*"]
    assert "basic_auth" not in handles["/v1/*"]
    assert "basic_auth" not in handles["/qr/*"]
    assert "basic_auth" not in handles[""]
    assert "api:8000" in handles["/v1/*"]
    assert "proxy:8000" in handles["/qr/*"]
    assert "reverse_proxy frontend:8080" in handles["*"]


def test_frontend_port_matches_the_public_mapping():
    yaml = pytest.importorskip("yaml")
    root = os.path.dirname(DEPLOY)
    with open(os.path.join(root, "docker-compose.yml")) as stream:
        frontend = yaml.safe_load(stream)["services"]["frontend"]
    assert "5173:8080" in frontend["ports"]


def test_the_internal_listener_serves_only_v1():
    handles = _handles(_site(":8081"))
    assert "api:8000" in handles["/v1/*"]
    assert "respond 404" in handles["*"]
    assert set(handles) == {"/v1/*", "*", ""}


def test_password_free_handles_forward_only_plain_paths():
    # Caddy matches `handle /v1/*` on the cleaned path but forwards the raw one: a path with
    # dot segments must be refused there, or it reaches the dashboard API with no password.
    expected = {("{$DOMAIN}", "/v1/*"): "v1", ("{$DOMAIN}", "/qr/*"): "qr", (":8081", "/v1/*"): "v1"}
    for (site, handle), prefix in expected.items():
        body = _handles(_site(site))[handle]
        assert f"import plain_path {prefix}" in [line.strip() for line in body.splitlines()], (site, handle)
        assert body.index("import plain_path") < body.index("reverse_proxy")

    snippet = _site("(plain_path)")
    assert "respond @not_plain 400" in snippet
    m = re.search(r'\.matches\("(.+)"\)', snippet)
    assert m and "{http.request.uri.path}" in snippet and " not expression " in snippet
    plain = re.compile(m.group(1).replace("{args[0]}", "v1"))
    for ok in ("/v1/scans", "/v1/usage", "/v1/scans/6f1c2a4e-1b2d-4c3e-9f00-123456789abc/report"):
        assert plain.match(ok), ok
    for bad in ("/tasks/x/artifacts/../../../v1/y", "/v1/../tasks", "/v1/scans/..", "/v1/./scans",
                "/v1//scans", "/v1/scans/", "/v1", "/V1/scans", "/v1/scans\\..\\x", "/v1/scans/a.b"):
        assert not plain.match(bad), bad


def test_the_proxy_lives_on_its_own_network():
    yaml = pytest.importorskip("yaml")

    class Loader(yaml.SafeLoader):
        pass

    # Compose's merge tags (`ports: !reset []`): read the value as written.
    Loader.add_constructor("!reset", lambda loader, node: loader.construct_sequence(node)
                           if isinstance(node, yaml.SequenceNode) else None)
    prod = yaml.load(open(os.path.join(DEPLOY, "docker-compose.prod.yml")), Loader=Loader)
    for name in ("proxy", "proxy-redis", "proxy-db"):
        assert prod["services"][name]["networks"] == ["proxy"], name
    assert sorted(prod["services"]["caddy"]["networks"]) == ["default", "proxy"]
    assert "proxy" in prod["networks"]
    # The internal listener is not published on the host.
    assert not any("8081" in str(p) for p in prod["services"]["caddy"]["ports"])


def test_play_integrity_is_on_in_production_unless_env_turns_it_off():
    # The beta can turn it off in .env; a droplet whose .env doesn't mention it enforces it.
    import re

    prod = open(os.path.join(DEPLOY, "docker-compose.prod.yml")).read()
    lines = [line.strip() for line in prod.splitlines() if "PLAY_INTEGRITY_ENFORCE:" in line]
    assert lines == ["PLAY_INTEGRITY_ENFORCE: ${PLAY_INTEGRITY_ENFORCE:-true}"]
    assert not re.search(r"PLAY_INTEGRITY_ENFORCE:\s*[\"']?false", prod)


def _remote_script():
    """The part of deploy.sh that runs on the droplet: the `bash -s <<'EOF'` heredoc."""
    lines = open(os.path.join(DEPLOY, "deploy.sh")).read().splitlines()
    start = next(i for i, line in enumerate(lines) if line.rstrip().endswith("bash -s <<'EOF'"))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "EOF")
    return lines[start + 1:end]


def test_the_droplet_script_is_read_whole_before_it_runs():
    # bash -s reads the script from stdin, which `docker compose exec` also reads: outside one
    # brace group, a command that reads stdin swallows the rest and bash still exits 0.
    import subprocess

    code = [line for line in _remote_script() if line.strip() and not line.lstrip().startswith("#")]
    assert code[0] == "{" and code[-1] == "}"
    assert subprocess.run(["bash", "-n"], input="\n".join(_remote_script()), text=True).returncode == 0

    # The same wrapper around a command that reads stdin: the line after it still runs.
    probe = "\n".join(["{", "set -euo pipefail", "if true; then", '  x="$(cat)"', "fi",
                       "echo after", "}", ""])
    out = subprocess.run(["bash", "-s"], input=probe, capture_output=True, text=True)
    assert (out.returncode, out.stdout) == (0, "after\n")
    unwrapped = probe.replace("{\n", "", 1).replace("\n}\n", "\n")
    assert subprocess.run(["bash", "-s"], input=unwrapped, capture_output=True, text=True).stdout == ""


def test_wpscan_token_is_only_exposed_to_site_worker():
    yaml = pytest.importorskip('yaml')
    root = os.path.dirname(DEPLOY)
    with open(os.path.join(root, 'docker-compose.yml')) as stream:
        services = yaml.safe_load(stream)['services']
    for name, service in services.items():
        env = service.get('environment', {})
        if name == 'site-worker':
            assert env.get('WPSCAN_API_TOKEN') == '${WPSCAN_API_TOKEN:-${WPSCAN_API:-}}'
        else:
            assert 'WPSCAN_API_TOKEN' not in env

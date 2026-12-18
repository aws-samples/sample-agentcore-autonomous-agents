# SPDX-License-Identifier: MIT-0
"""Tests for ``forge dashboard`` (docs/CONTRACT.md §8).

The server is **not** mocked. Every test here binds a real socket on a real ephemeral port and
talks to it over loopback, because the properties worth testing are exactly the ones a mocked
handler cannot have: which address the socket is bound to, what the server does with a
``Host`` header, and whether a rejected request ever reaches the signer. Several tests send
the request bytes by hand with :func:`raw_request` rather than through ``httpx``, so that a
hostile request target (``GET http://evil.example.com/jobs``, ``/assets/../../etc/passwd``)
arrives exactly as written instead of being normalised by a well-behaved client.

Only two things are doubles: the AWS signer (:class:`StubSigner`, so no credentials are needed
and the signed headers are observable) and the upstream API (an ``httpx.MockTransport``, so the
proxy's real request-building and the real response path are exercised).
"""

from __future__ import annotations

import ast
import io
import json
import re
import socket
import threading
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from forge_cli import config as config_module
from forge_cli import dashboard, main
from forge_cli.client import AuthError

API = "https://api.test/prod"
TOKEN_HEADER = dashboard.TOKEN_HEADER

# A plausible SigV4 header, so a leak test looks for something realistic.
STUB_AUTHORIZATION = (
    "AWS4-HMAC-SHA256 Credential=AKIAstub/20261023/eu-west-1/execute-api/aws4_request, "
    "SignedHeaders=host;x-amz-date, Signature=0123456789abcdef"
)

runner = CliRunner()


# --- doubles --------------------------------------------------------------------------------


class StubSigner:
    """Records what it was asked to sign and returns a realistic SigV4 header set."""

    def __init__(self, *, failure: Exception | None = None) -> None:
        self.failure = failure
        self.signed: list[tuple[str, str, bytes]] = []

    def sign(self, method: str, url: str, body: bytes) -> Mapping[str, str]:
        self.signed.append((method, url, body))
        if self.failure is not None:
            raise self.failure
        return {
            "Authorization": STUB_AUTHORIZATION,
            "X-Amz-Date": "20261023T101500Z",
        }

    def credential_hint(self) -> str:
        return "Run: aws sso login --profile forge-dev"


@dataclass
class Served:
    """A running server plus everything a test needs to interrogate it."""

    server: dashboard.DashboardServer
    signer: StubSigner
    log: io.StringIO
    upstream: list[httpx.Request]

    @property
    def token(self) -> str:
        return self.server.settings.token

    @property
    def port(self) -> int:
        return self.server.server_port

    @property
    def origin(self) -> str:
        return self.server.origin

    def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", path, **kwargs)

    def request(
        self, method: str, path: str, *, token: str | None = "", **kwargs: Any
    ) -> httpx.Response:
        """One request over loopback. ``token`` defaults to this launch's real token."""
        headers: dict[str, str] = dict(kwargs.pop("headers", {}) or {})
        if token is not None:
            headers[TOKEN_HEADER] = self.token if token == "" else token  # nosec B105
        with httpx.Client(base_url=self.origin, timeout=10.0) as client:
            return client.request(method, path, headers=headers, **kwargs)


# --- fixtures -------------------------------------------------------------------------------


@pytest.fixture
def bundle(tmp_path: Path) -> Path:
    """A stand-in for what ``npm run build`` writes into ``forge_cli/web/``."""
    web = tmp_path / "web"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<!doctype html><title>agent-forge</title>", "utf-8")
    (web / "assets" / "app-abc123.js").write_text("export const forge = 1;\n", "utf-8")
    (web / "assets" / "app-abc123.css").write_text(":root{color:red}\n", "utf-8")
    # Planted outside the bundle: a successful traversal would read this.
    (tmp_path / "outside-the-bundle.txt").write_text("NOT-FOR-THE-BROWSER", "utf-8")
    return web


def make_settings(bundle: Path) -> dashboard.DashboardSettings:
    return dashboard.DashboardSettings(
        app="agent-forge",
        stage="dev",
        region="eu-west-1",
        api_url=API,
        bundle=bundle,
        token=dashboard.new_token(),
    )


@pytest.fixture
def served(bundle: Path) -> Iterator[Served]:
    recorded: list[httpx.Request] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        return httpx.Response(200, json={"items": [], "seenPath": request.url.path})

    signer = StubSigner()
    log = io.StringIO()
    server = dashboard.build_server(
        make_settings(bundle),
        port=0,
        signer=signer,
        transport=httpx.MockTransport(upstream),
        log_stream=log,
    )
    thread = dashboard.serve_in_thread(server)
    try:
        yield Served(server=server, signer=signer, log=log, upstream=recorded)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# --- helpers --------------------------------------------------------------------------------


@dataclass
class RawResponse:
    status: int
    headers: dict[str, str]
    body: bytes


def raw_request(
    port: int,
    target: str,
    *,
    method: str = "GET",
    host: str | None = None,
    extra: Mapping[str, str] | None = None,
    body: bytes = b"",
) -> RawResponse:
    """Send a request target verbatim, bypassing any client-side URL normalisation."""
    lines = [f"{method} {target} HTTP/1.1"]
    lines.append(f"Host: {host if host is not None else f'127.0.0.1:{port}'}")
    lines.append("Connection: close")
    for name, value in (extra or {}).items():
        lines.append(f"{name}: {value}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body

    with socket.create_connection(("127.0.0.1", port), timeout=10.0) as sock:
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    data = b"".join(chunks)
    head, _, rest = data.partition(b"\r\n\r\n")
    head_lines = head.decode("latin-1").split("\r\n")
    status = int(head_lines[0].split(" ")[1])
    headers = {}
    for line in head_lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return RawResponse(status=status, headers=headers, body=rest)


def _code_string_literals(source: str) -> list[str]:
    """Every string literal the interpreter can see, with docstrings excluded."""
    tree = ast.parse(source)
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and isinstance(node.body[0].value.value, str)
    }
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
    ]


def error_code(response: httpx.Response | RawResponse) -> str:
    payload = json.loads(response.body if isinstance(response, RawResponse) else response.text)
    return str(payload["error"]["code"])


# --- §8.2.1: loopback only ------------------------------------------------------------------


def test_the_server_is_bound_to_loopback_and_never_a_wildcard(served: Served) -> None:
    host, port = served.server.server_address[:2]  # type: ignore[misc]
    assert host == "127.0.0.1"
    assert host != "0.0.0.0"  # noqa: S104 - asserting the absence of a wildcard bind  # nosec B104
    assert port > 0
    assert dashboard.LOOPBACK_ADDRESS == "127.0.0.1"


def test_no_option_can_change_the_bind_address() -> None:
    """§8.2.1 — the address must not be reachable from any flag, env var, or parameter."""
    # Executable string literals only: prose about `0.0.0.0` in a docstring is the point of
    # the rule, while a `0.0.0.0` the interpreter can see would be a violation of it.
    for literal in _code_string_literals(Path(dashboard.__file__).read_text("utf-8")):
        assert not re.fullmatch(r"0\.0\.0\.0|::", literal.strip()), literal
    assert _code_string_literals(Path(dashboard.__file__).read_text("utf-8")).count(
        "127.0.0.1"
    ) == 1, "loopback should be spelled once, as the constant"

    for name in ("host", "address", "bind", "interface"):
        assert name not in dashboard.build_server.__annotations__
        assert name not in dashboard.run_dashboard.__annotations__
    # The `forge dashboard` command itself exposes only these options.
    command = next(c for c in main.app.registered_commands if c.callback.__name__ == "dashboard")
    assert set(command.callback.__annotations__) == {
        "port",
        "no_browser",
        "app_name",
        "stage",
        "region",
        "profile",
        "return",
    }


# --- §8.2.2: the per-launch token -----------------------------------------------------------


def test_the_token_is_32_bytes_of_url_safe_randomness_and_unique_per_launch() -> None:
    tokens = {dashboard.new_token() for _ in range(50)}
    assert len(tokens) == 50
    for token in tokens:
        # token_urlsafe(32) is 43 base64url characters.
        assert len(token) >= 43
        assert re.fullmatch(r"[A-Za-z0-9_-]+", token)


@pytest.mark.parametrize("path", ["/api/jobs", "/local-config"])
@pytest.mark.parametrize("token", [None, "not-the-token", ""])
def test_a_request_without_a_valid_token_is_forbidden(
    served: Served, path: str, token: str | None
) -> None:
    """§8.2.2 — both token-guarded route families, with no token and with a wrong one."""
    supplied = None if token is None else (token or "wrong")
    response = served.request("GET", path, token=supplied)

    assert response.status_code == 403
    assert error_code(response) == "MissingLocalToken"
    assert not served.upstream, "a tokenless request must never reach the API"
    assert not served.signer.signed, "a tokenless request must never be signed"


def test_a_non_ascii_token_header_is_refused_not_crashed_on(served: Served) -> None:
    """``secrets.compare_digest`` raises on a non-ASCII ``str``, so the comparison is on bytes."""
    response = raw_request(
        served.port, "/local-config", extra={TOKEN_HEADER: "t\xf8ken-with-a-slash-o"}
    )

    assert response.status == 403
    assert error_code(response) == "MissingLocalToken"


def test_the_token_unlocks_both_guarded_routes(served: Served) -> None:
    assert served.get("/local-config").status_code == 200
    assert served.get("/api/jobs").status_code == 200


def test_the_token_is_never_written_to_disk(served: Served, tmp_path: Path) -> None:
    """§8.2.2 — minted per invocation and held in memory only."""
    token = served.token
    served.get("/local-config")
    offenders = [
        path
        for path in tmp_path.rglob("*")
        if path.is_file() and token in path.read_text("utf-8", errors="ignore")
    ]
    assert offenders == []


# --- §8.2.3: Host validation (DNS rebinding) ------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "evil.example.com",
        "evil.example.com:80",
        "127.0.0.1",
        "localhost",
        "127.0.0.1:1",
        "[::1]",
        "",
    ],
)
def test_a_foreign_host_header_is_rejected(served: Served, host: str) -> None:
    """A rebinding page controls DNS but not the Host header, so this is the defence."""
    response = raw_request(
        served.port, "/api/jobs", host=host, extra={TOKEN_HEADER: served.token}
    )

    assert response.status == 403
    assert error_code(response) == "ForbiddenHost"
    assert not served.upstream
    assert not served.signer.signed


@pytest.mark.parametrize("template", ["127.0.0.1:{port}", "localhost:{port}"])
def test_both_loopback_spellings_are_accepted(served: Served, template: str) -> None:
    response = raw_request(
        served.port,
        "/api/jobs",
        host=template.format(port=served.port),
        extra={TOKEN_HEADER: served.token},
    )
    assert response.status == 200


def test_the_host_check_runs_before_the_static_bundle_too(served: Served) -> None:
    response = raw_request(served.port, "/", host="evil.example.com")
    assert response.status == 403


# --- §8.2.4: Origin, and no CORS at all -----------------------------------------------------


@pytest.mark.parametrize(
    "origin",
    [
        "https://evil.example.com",
        "http://127.0.0.1:1",
        "http://localhost",
        "null",
    ],
)
def test_a_foreign_origin_is_rejected(served: Served, origin: str) -> None:
    response = served.get("/api/jobs", headers={"Origin": origin})

    assert response.status_code == 403
    assert error_code(response) == "ForbiddenOrigin"
    assert not served.upstream


def test_this_servers_own_origin_is_accepted(served: Served) -> None:
    response = served.get("/api/jobs", headers={"Origin": served.origin})
    assert response.status_code == 200


def test_no_response_ever_carries_a_cors_header(served: Served) -> None:
    """§8.2.4 — including on errors, and in particular never ``*``."""
    responses = [
        served.get("/"),
        served.get("/assets/app-abc123.js"),
        served.get("/local-config"),
        served.get("/api/jobs"),
        served.get("/api/jobs", token="wrong"),  # nosec B106
        served.get("/api/nope"),
        served.get("/does-not-exist"),
        served.request("OPTIONS", "/api/jobs"),
        served.request("OPTIONS", "/"),
    ]
    for response in responses:
        cors = [name for name in response.headers if name.lower().startswith("access-control-")]
        assert cors == [], f"{response.request.url} leaked CORS headers: {cors}"
    # A preflight is not answered at all: answering one is the first step to allowing CORS.
    assert responses[-2].status_code == 403
    assert responses[-1].status_code == 405


def test_every_response_carries_a_strict_content_security_policy(served: Served) -> None:
    """Job and PR text shown by the SPA is written by code running in a job: a strict CSP
    with no 'unsafe-inline' is the backstop if any of it ever reaches the DOM as markup."""
    for response in (
        served.get("/"),
        served.get("/assets/app-abc123.js"),
        served.get("/api/jobs"),
        served.get("/does-not-exist"),
    ):
        policy = response.headers.get("Content-Security-Policy", "")
        directives = {d.strip().split()[0]: d.strip() for d in policy.split(";") if d.strip()}
        assert directives.get("script-src") == "script-src 'self'", response.request.url
        assert directives.get("frame-ancestors") == "frame-ancestors 'none'"
        assert directives.get("object-src") == "object-src 'none'"
        assert "unsafe-inline" not in policy and "unsafe-eval" not in policy


# --- §8.2.5: ephemeral port -----------------------------------------------------------------


def test_the_default_port_is_ephemeral(served: Served) -> None:
    assert served.port > 0
    # Nothing predictable: the OS picked it, and the caller asked for 0.
    assert served.server.origin == f"http://127.0.0.1:{served.port}"


def test_an_explicit_port_is_honoured(bundle: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        chosen = int(probe.getsockname()[1])

    server = dashboard.build_server(make_settings(bundle), port=chosen, signer=StubSigner())
    try:
        assert server.server_port == chosen
        assert server.server_address[0] == "127.0.0.1"  # type: ignore[index]
    finally:
        server.server_close()


# --- §8.2.6: bounded proxy ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/jobs"),
        ("GET", "/api/jobs?status=RUNNING&limit=20"),
        ("GET", "/api/jobs/11111111-2222-3333-4444-555555555555"),
        ("GET", "/api/jobs/11111111-2222-3333-4444-555555555555/events?since=4"),
        ("GET", "/api/harnesses"),
        ("GET", "/api/config"),
        ("GET", "/api/prs?repo=owner/name"),
        ("POST", "/api/jobs/11111111-2222-3333-4444-555555555555/cancel"),
    ],
)
def test_the_contract_routes_are_forwarded_to_the_discovered_api_base(
    served: Served, method: str, path: str
) -> None:
    response = served.request(method, path)

    assert response.status_code == 200
    assert len(served.upstream) == 1
    forwarded = served.upstream[0]
    expected = API + path[len("/api") :]
    assert str(forwarded.url) == expected
    assert forwarded.headers["Authorization"] == STUB_AUTHORIZATION


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/secrets"),
        ("GET", "/api/"),
        ("GET", "/api"),
        ("DELETE", "/api/jobs"),
        ("PUT", "/api/jobs/11111111-2222-3333-4444-555555555555"),
        ("POST", "/api/jobs/11111111-2222-3333-4444-555555555555"),
        ("POST", "/api/harnesses"),
        ("GET", "/api/jobs/11111111-2222-3333-4444-555555555555/artifacts"),
    ],
)
def test_anything_outside_the_contract_routes_is_refused(
    served: Served, method: str, path: str
) -> None:
    response = served.request(method, path)

    assert response.status_code in {403, 405}
    assert not served.upstream, f"{method} {path} must not be forwarded"
    assert not served.signer.signed, f"{method} {path} must not be signed"


@pytest.mark.parametrize(
    "target",
    [
        "http://evil.example.com/jobs",
        "https://evil.example.com/jobs",
        "//evil.example.com/jobs",
        "http://evil.example.com/api/jobs",
    ],
)
def test_an_absolute_url_in_the_request_target_is_refused(served: Served, target: str) -> None:
    """The proxy chooses the upstream, not the caller.

    ``GET http://host/path`` is a legal HTTP/1.1 request target (it is how a request to a
    forward proxy looks), so a proxy that forwarded it would let the caller pick the host it
    signs for. The protocol-relative form lands as a 404 instead of a 403 because the stdlib
    collapses its leading slashes before the handler sees it — either way nothing is signed.
    """
    response = raw_request(served.port, target, extra={TOKEN_HEADER: served.token})

    assert response.status in {403, 404}
    assert error_code(response) in {"AbsoluteUrlRefused", "NotFound"}
    assert not served.upstream
    assert not served.signer.signed


def test_a_proxy_style_absolute_target_names_the_refusal(served: Served) -> None:
    response = raw_request(
        served.port, "http://evil.example.com/jobs", extra={TOKEN_HEADER: served.token}
    )
    assert response.status == 403
    assert error_code(response) == "AbsoluteUrlRefused"


@pytest.mark.parametrize(
    "target",
    [
        "/assets/../index.html",
        "/assets/../../outside-the-bundle.txt",
        "/assets/..%2f..%2foutside-the-bundle.txt",
        "/assets/%2e%2e/%2e%2e/outside-the-bundle.txt",
        "/api/jobs/../../local-config",
        "/api/../api/jobs",
        "/../cli/pyproject.toml",
    ],
)
def test_path_traversal_is_refused(served: Served, target: str) -> None:
    response = raw_request(served.port, target, extra={TOKEN_HEADER: served.token})

    assert response.status in {403, 404}
    assert b"NOT-FOR-THE-BROWSER" not in response.body
    assert b"pyproject" not in response.body
    assert not served.upstream


def test_an_asset_name_outside_the_bundle_shape_is_not_served(served: Served) -> None:
    for target in ("/assets/.env", "/assets/a/b/c/d.js", "/assets/nope.js"):
        assert served.get(target).status_code == 404


def test_a_symlink_planted_in_the_bundle_cannot_escape_it(
    served: Served, bundle: Path, tmp_path: Path
) -> None:
    (bundle / "assets" / "leak.txt").symlink_to(tmp_path / "outside-the-bundle.txt")

    response = served.get("/assets/leak.txt")

    assert response.status_code == 404
    assert "NOT-FOR-THE-BROWSER" not in response.text


def test_the_body_is_forwarded_and_covered_by_the_signature(served: Served) -> None:
    payload = {"harness": "claude", "prompt": "ship it", "repo": "acme/widgets"}

    response = served.request("POST", "/api/jobs", json=payload)

    assert response.status_code == 200
    assert json.loads(served.upstream[0].content) == payload
    # The proxy signs the exact bytes it forwards, or API Gateway rejects the signature.
    signed_method, signed_url, signed_body = served.signer.signed[0]
    assert signed_method == "POST"
    assert signed_url == f"{API}/jobs"
    assert json.loads(signed_body) == payload
    assert signed_body == served.upstream[0].content


def test_the_query_string_is_part_of_what_gets_signed(served: Served) -> None:
    served.get("/api/jobs?status=RUNNING&limit=20")

    _method, signed_url, _body = served.signer.signed[0]
    assert signed_url == f"{API}/jobs?status=RUNNING&limit=20"


def test_an_oversized_body_is_refused_before_it_is_signed(served: Served) -> None:
    response = served.request(
        "POST", "/api/jobs", content=b"x" * (dashboard._MAX_BODY_BYTES + 1)
    )

    assert response.status_code == 413
    assert not served.signer.signed


# --- §8.2.7: nothing sensitive is logged ----------------------------------------------------


def test_the_token_never_appears_in_anything_the_server_logs(served: Served) -> None:
    """The token rides in the first URL's query string, which is exactly what a naive
    ``http.server`` access log writes verbatim."""
    token = served.token
    # The launch URL, a good API call, a rejected one, and a 404 — four shapes of log line.
    with httpx.Client(base_url=served.origin, timeout=10.0) as client:
        client.get(f"/?t={token}")
        client.get("/api/jobs", headers={TOKEN_HEADER: token})
        client.get("/api/jobs", headers={TOKEN_HEADER: "wrong"})
        client.get(f"/local-config?t={token}", headers={TOKEN_HEADER: token})
        client.get("/nope")
    raw_request(served.port, f"/?t={token}")

    written = served.log.getvalue()
    assert written.strip(), "the server should log requests at all"
    assert token not in written
    # No query string reaches a log line in the first place, which is the strongest form of
    # "the token is not logged": `_sanitize` below is the second layer, not the first.
    assert "?" not in written
    # Nor the signature, nor anything credential-shaped.
    assert "AWS4-HMAC-SHA256" not in written
    assert "Authorization" not in written
    assert STUB_AUTHORIZATION not in written
    # It is still a useful log: method, path and status survive.
    assert '"GET /api/jobs" 200' in written
    assert '"GET /local-config"' in written


def test_sanitize_removes_the_token_from_a_stdlib_style_log_line() -> None:
    token = dashboard.new_token()
    line = f'127.0.0.1 - - "GET /?t={token} HTTP/1.1" 200 -'

    cleaned = dashboard._sanitize(line, token)

    assert token not in cleaned
    assert "GET /" in cleaned and "200" in cleaned


def test_local_config_carries_no_credentials(served: Served) -> None:
    response = served.get("/local-config")

    payload = response.json()
    assert set(payload) == {"stage", "region", "app", "apiUrl"}
    assert payload == {
        "stage": "dev",
        "region": "eu-west-1",
        "app": "agent-forge",
        "apiUrl": API,
    }
    flat = response.text.lower()
    for forbidden in ("aws_", "secret", "sessiontoken", "accesskey", "credential", "signature"):
        assert forbidden not in flat
    assert served.token not in response.text


# --- static bundle (§8.1) -------------------------------------------------------------------


def test_the_index_is_served_without_a_token(served: Served) -> None:
    """The SPA has to load before it can send the token it reads from the URL."""
    response = served.get("/", token=None)

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert "agent-forge" in response.text


@pytest.mark.parametrize(
    ("name", "content_type"),
    [
        ("app-abc123.js", "text/javascript; charset=utf-8"),
        ("app-abc123.css", "text/css; charset=utf-8"),
    ],
)
def test_assets_are_served_with_a_deterministic_content_type(
    served: Served, name: str, content_type: str
) -> None:
    response = served.get(f"/assets/{name}", token=None)

    assert response.status_code == 200
    assert response.headers["content-type"] == content_type
    assert response.headers["x-content-type-options"] == "nosniff"


def test_an_unknown_path_is_a_404_naming_what_is_served(served: Served) -> None:
    response = served.get("/jobs/123")

    assert response.status_code == 404
    assert "/local-config" in response.text


# --- upstream failures ----------------------------------------------------------------------


def test_expired_credentials_surface_as_a_503_with_the_sso_hint(bundle: Path) -> None:
    signer = StubSigner(failure=AuthError("No usable AWS credentials.\nRun: aws sso login"))
    server = dashboard.build_server(
        make_settings(bundle),
        port=0,
        signer=signer,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})),
        log_stream=io.StringIO(),
    )
    thread = dashboard.serve_in_thread(server)
    try:
        served = Served(server=server, signer=signer, log=io.StringIO(), upstream=[])
        response = served.get("/api/jobs")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert response.status_code == 503
    assert error_code(response) == "CredentialsUnavailable"
    assert "aws sso login" in response.text


def test_an_upstream_error_status_is_passed_through(bundle: Path) -> None:
    def upstream(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": {"code": "NotFound", "message": "no job"}})

    server = dashboard.build_server(
        make_settings(bundle),
        port=0,
        signer=StubSigner(),
        transport=httpx.MockTransport(upstream),
        log_stream=io.StringIO(),
    )
    thread = dashboard.serve_in_thread(server)
    try:
        served = Served(server=server, signer=StubSigner(), log=io.StringIO(), upstream=[])
        response = served.get("/api/jobs/11111111-2222-3333-4444-555555555555")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert response.status_code == 404
    assert error_code(response) == "NotFound"


def test_concurrent_requests_are_served_in_parallel(served: Served) -> None:
    """The SPA polls while the page is open; one slow call must not stall the next."""
    results: list[int] = []
    lock = threading.Lock()

    def hit() -> None:
        status = served.get("/api/jobs").status_code
        with lock:
            results.append(status)

    threads = [threading.Thread(target=hit) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)

    assert results == [200] * 8


# --- the command itself ---------------------------------------------------------------------


def _stub_command(
    monkeypatch: pytest.MonkeyPatch,
    *,
    bundle: Path | None,
    signer: Any | None = None,
) -> None:
    monkeypatch.setattr(dashboard, "locate_bundle", lambda: bundle)
    monkeypatch.setattr(
        dashboard,
        "resolve_config",
        lambda **_kwargs: config_module.ForgeCliConfig(
            app="agent-forge", stage="dev", region="eu-west-1", api_url=API, profile="forge-dev"
        ),
    )
    if signer is not None:
        monkeypatch.setattr(dashboard, "SigV4Signer", lambda **_kwargs: signer)


def test_a_missing_bundle_exits_two_with_the_build_instruction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§8.1 — fail loudly rather than starting a half-working server."""
    _stub_command(monkeypatch, bundle=None)

    result = runner.invoke(main.app, ["dashboard", "--no-browser"])

    assert result.exit_code == main.EXIT_USAGE
    assert "npm run build" in result.stderr
    assert "web/" in result.stderr


def test_the_bundle_is_looked_up_as_package_data(monkeypatch: pytest.MonkeyPatch) -> None:
    """``locate_bundle`` must find ``forge_cli/web/index.html``, not a CWD-relative path."""
    import importlib.resources

    assert dashboard.BUNDLE_DIR_NAME == "web"
    expected = Path(str(importlib.resources.files("forge_cli") / "web"))
    seen: list[Path] = []

    class FakeTraversable:
        def __init__(self, path: Path) -> None:
            self.path = path

        def __truediv__(self, other: str) -> FakeTraversable:
            return FakeTraversable(self.path / other)

        def is_file(self) -> bool:
            seen.append(self.path)
            return True

        def __str__(self) -> str:
            return str(self.path)

    monkeypatch.setattr(
        importlib.resources, "files", lambda _pkg: FakeTraversable(expected.parent)
    )
    assert dashboard.locate_bundle() == expected
    assert seen == [expected / "index.html"]


def test_missing_credentials_exit_three_before_anything_listens(
    monkeypatch: pytest.MonkeyPatch, bundle: Path
) -> None:
    class DeadSigner(StubSigner):
        def ensure_credentials(self) -> None:
            raise AuthError(
                "No usable AWS credentials for profile 'forge-dev'.\n"
                "Run: aws sso login --profile forge-dev"
            )

    _stub_command(monkeypatch, bundle=bundle, signer=DeadSigner())

    def no_server(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("the server must not bind before credentials are resolved")

    monkeypatch.setattr(dashboard, "build_server", no_server)

    result = runner.invoke(main.app, ["dashboard", "--no-browser"])

    assert result.exit_code == main.EXIT_AUTH
    assert "aws sso login --profile forge-dev" in result.stderr


def test_ctrl_c_exits_130_quietly_and_prints_the_tokenised_url(
    monkeypatch: pytest.MonkeyPatch, bundle: Path
) -> None:
    class Signer(StubSigner):
        def ensure_credentials(self) -> None:
            return None

    _stub_command(monkeypatch, bundle=bundle, signer=Signer())
    closed: list[str] = []

    def interrupt(self: dashboard.DashboardServer, **_kwargs: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(dashboard.DashboardServer, "serve_forever", interrupt)
    real_close = dashboard.DashboardServer.server_close

    def record_close(self: dashboard.DashboardServer) -> None:
        closed.append("closed")
        real_close(self)

    monkeypatch.setattr(dashboard.DashboardServer, "server_close", record_close)
    opened: list[str] = []
    monkeypatch.setattr(dashboard.webbrowser, "open", lambda url: opened.append(url) or True)

    result = runner.invoke(main.app, ["dashboard"])

    assert result.exit_code == main.EXIT_INTERRUPTED
    assert "Traceback" not in result.output
    # The URL goes to stdout with the token, so a headless box can still be used.
    printed = result.stdout.strip().splitlines()[-1]
    assert printed.startswith("http://127.0.0.1:")
    assert "?t=" in printed
    assert opened == [printed]
    assert closed == ["closed"], "the listening socket must be released on Ctrl-C"


def test_no_browser_opens_nothing(monkeypatch: pytest.MonkeyPatch, bundle: Path) -> None:
    class Signer(StubSigner):
        def ensure_credentials(self) -> None:
            return None

    _stub_command(monkeypatch, bundle=bundle, signer=Signer())
    monkeypatch.setattr(dashboard.DashboardServer, "serve_forever", lambda _s, **_k: None)
    opened: list[str] = []
    monkeypatch.setattr(dashboard.webbrowser, "open", lambda url: opened.append(url) or True)

    result = runner.invoke(main.app, ["dashboard", "--no-browser"])

    assert result.exit_code == main.EXIT_OK
    assert opened == []


@pytest.mark.parametrize("port", ["-1", "70000"])
def test_an_impossible_port_is_a_usage_error(
    monkeypatch: pytest.MonkeyPatch, bundle: Path, port: str
) -> None:
    _stub_command(monkeypatch, bundle=bundle)

    result = runner.invoke(main.app, ["dashboard", "--no-browser", "--port", port])

    assert result.exit_code == main.EXIT_USAGE

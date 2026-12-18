# SPDX-License-Identifier: MIT-0
"""``forge dashboard`` — serve the dashboard from localhost (docs/CONTRACT.md §8).

Nothing is hosted on the public internet: no S3 site, no CloudFront, no Cognito. The bundle
ships as package data inside this distribution and the local server does two jobs at once —
it serves those static files, and it proxies ``/api/*`` to the stage's API with a SigV4
signature, because a browser can neither sign a request nor be trusted to hold AWS
credentials.

That makes this an unauthenticated listener which will sign anything it accepts, so done
carelessly it is strictly worse than the hosted dashboard it replaces. §8.2 is therefore a
list of requirements, not suggestions, and each one is implemented here against a specific
attack:

1. **Loopback only.** The bind address is :data:`LOOPBACK_ADDRESS` and no option reaches it.
   A ``0.0.0.0`` bind would hand everyone on the café wifi the caller's AWS API.
2. **A per-launch token** from ``secrets.token_urlsafe(32)``, never written to disk, required
   on ``/api/*`` and ``/local-config`` and compared with ``secrets.compare_digest``. Without
   it any local process — or any web page, see 3 and 4 — could drive the proxy.
3. **Exact ``Host`` validation.** This is the DNS-rebinding defence: a hostile page can make
   its own domain resolve to 127.0.0.1, at which point the browser *will* connect here and
   send that page's cookies; what it cannot do is forge the ``Host`` header, so a request whose
   Host is not literally ``127.0.0.1:<port>``/``localhost:<port>`` is refused.
4. **Foreign ``Origin`` refused, and no CORS headers are emitted at all** — not even on an
   error, and never ``Access-Control-Allow-Origin: *``. The browser's own same-origin policy
   is then the second lock on 2.
5. **An ephemeral port by default**, so a page cannot guess where to knock.
6. **A bounded route allowlist**, not a URL forwarder: the upstream URL is built from the
   discovered API base plus the request path, and absolute URLs, ``..`` segments and anything
   outside §6's routes are refused before a signature is ever computed.
7. **Nothing sensitive is logged.** The token travels in the first URL's query string, so
   every log line is passed through :func:`_sanitize`, which strips query strings and the
   token itself. The signed ``Authorization`` header and the credentials are never rendered.

Implemented on the standard library's :class:`~http.server.ThreadingHTTPServer`: a dashboard
is a handful of requests per second from exactly one browser, so an ASGI server would be a new
runtime dependency bought for nothing. Threaded rather than serial because the SPA polls while
holding the page open, and one slow upstream call must not stall the asset that renders it.
"""

from __future__ import annotations

import importlib.resources  # nosemgrep: python37-compatibility-importlib2
import json as jsonlib
import re
import secrets
import sys
import threading
import webbrowser
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, unquote, urlsplit

import httpx
import typer

from . import __version__
from .client import AuthError, RequestSigner, SigV4Signer
from .config import ForgeCliConfig, resolve_config
from .main import EXIT_INTERRUPTED, EXIT_USAGE, _err, _print_error, _write_line

# §8.2.1. A constant, not a parameter: there is deliberately no way to pass another address.
LOOPBACK_ADDRESS: Final[str] = "127.0.0.1"

# §8.2.2.
TOKEN_HEADER: Final[str] = "X-Forge-Local-Token"
TOKEN_NBYTES: Final[int] = 32

# Where the prebuilt SPA lives inside the installed package (§8.1).
BUNDLE_DIR_NAME: Final[str] = "web"
INDEX_FILE: Final[str] = "index.html"
ASSETS_DIR_NAME: Final[str] = "assets"

BUNDLE_MISSING_MESSAGE: Final[str] = (
    "The dashboard bundle is not in this installation of the CLI, so there is nothing to "
    "serve.\n"
    "Build it and reinstall:\n"
    "  cd web && npm install && npm run build\n"
    "  cd ../cli && pip install -e .        # or: pipx install --force .\n"
    "`npm run build` writes the bundle into cli/forge_cli/web/, which ships as package data "
    "inside the distribution (docs/CONTRACT.md §8.1)."
)

# §8.2.6 — the §6 route shapes, matched as (method, path) pairs so `DELETE /jobs` is refused
# just as firmly as an unknown path. A job id is a UUIDv4; the pattern stays slightly looser
# than a strict UUID so the API, not the proxy, owns id validation.
_JOB_ID: Final[str] = r"[A-Za-z0-9-]{1,64}"
_API_ROUTES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("POST", re.compile(r"^/jobs$")),
    ("GET", re.compile(r"^/jobs$")),
    ("GET", re.compile(rf"^/jobs/{_JOB_ID}$")),
    ("GET", re.compile(rf"^/jobs/{_JOB_ID}/events$")),
    ("POST", re.compile(rf"^/jobs/{_JOB_ID}/cancel$")),
    ("GET", re.compile(r"^/harnesses$")),
    ("GET", re.compile(r"^/config$")),
    ("GET", re.compile(r"^/prs$")),
)

_API_PREFIX: Final[str] = "/api"
_LOCAL_CONFIG_PATH: Final[str] = "/local-config"

# An asset name a Vite build can actually produce. Anything else is refused before a path is
# ever joined, which is the first of the two traversal defences (the second is the
# is_relative_to check in `_asset_path`).
_ASSET_SEGMENT: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_MAX_ASSET_DEPTH: Final[int] = 3

# A dashboard request body is a `POST /jobs` payload: §4.1 caps the prompt at 32768 chars, so
# a megabyte is generous. The cap exists so a local process cannot make the server buffer
# unbounded memory.
_MAX_BODY_BYTES: Final[int] = 1 << 20

_PROXY_TIMEOUT_SEC: Final[float] = 30.0

# Explicit rather than `mimetypes.guess_type`, whose answers vary with the machine's
# /etc/mime.types — a dashboard that renders as plain text on one laptop is a bad surprise.
_CONTENT_TYPES: Final[dict[str, str]] = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".ico": "image/vnd.microsoft.icon",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".map": "application/json",
    ".mjs": "text/javascript; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".webp": "image/webp",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
}
_DEFAULT_CONTENT_TYPE: Final[str] = "application/octet-stream"

_JSON_CONTENT_TYPE: Final[str] = "application/json"
#: Sent on every response. No 'unsafe-inline' anywhere: the Vite build emits only external
#: module scripts and stylesheets (web/index.html), and React sets style props through the
#: CSSOM, which style-src does not govern.
CONTENT_SECURITY_POLICY: Final[str] = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)


# --- the bundle (CONTRACT §8.1) ---------------------------------------------------------------


def locate_bundle() -> Path | None:
    """Return the packaged bundle directory, or None if this install has no bundle.

    ``importlib.resources`` is used rather than ``__file__`` arithmetic so the lookup follows
    the installed package wherever it ended up (pipx venv, editable install, site-packages).
    """
    try:
        root = importlib.resources.files(__package__ or "forge_cli")
    except (ModuleNotFoundError, TypeError):  # pragma: no cover - defensive
        return None
    candidate = root / BUNDLE_DIR_NAME
    if not (candidate / INDEX_FILE).is_file():
        return None
    # The bundle is plain package data in a normal (unzipped) install, which is what pip and
    # pipx produce; a zipped egg would need `as_file` to materialise it, and is not supported.
    return Path(str(candidate))


# --- server -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class DashboardSettings:
    """Everything one launch of the server needs. ``token`` is the only secret, and it exists
    only in this process's memory (§8.2.2)."""

    app: str
    stage: str
    region: str | None
    api_url: str
    bundle: Path
    token: str

    @property
    def index(self) -> Path:
        return self.bundle / INDEX_FILE

    @property
    def assets(self) -> Path:
        return self.bundle / ASSETS_DIR_NAME

    def local_config(self) -> dict[str, Any]:
        """``GET /local-config`` (§8.1). Deliberately contains no credential of any kind: it
        is read by the browser, and the browser's whole purpose here is to not hold one."""
        return {
            "stage": self.stage,
            "region": self.region,
            "app": self.app,
            "apiUrl": self.api_url,
        }


class DashboardServer(ThreadingHTTPServer):
    """Loopback-only HTTP server holding the per-launch settings and the signing proxy."""

    def __init__(
        self,
        settings: DashboardSettings,
        *,
        port: int,
        signer: RequestSigner,
        transport: httpx.BaseTransport | None = None,
        log_stream: Any | None = None,
    ) -> None:
        # §8.2.1: the address is this constant. There is no parameter for it, so no flag, env
        # var or config file can widen the bind beyond loopback.
        super().__init__((LOOPBACK_ADDRESS, port), _DashboardHandler)
        self.settings = settings
        self.signer = signer
        self.log_stream = log_stream
        self.upstream = httpx.Client(
            timeout=httpx.Timeout(_PROXY_TIMEOUT_SEC, connect=10.0),
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": f"agent-forge-cli/{__version__} (dashboard proxy)"},
        )

    @property
    def origin(self) -> str:
        return f"http://{LOOPBACK_ADDRESS}:{self.server_port}"

    @property
    def allowed_hosts(self) -> frozenset[str]:
        """§8.2.3 — the only two authorities this server answers to."""
        port = self.server_port
        return frozenset({f"{LOOPBACK_ADDRESS}:{port}", f"localhost:{port}"})

    @property
    def allowed_origins(self) -> frozenset[str]:
        """§8.2.4 — this server's own origin, under either loopback spelling."""
        port = self.server_port
        return frozenset({f"http://{LOOPBACK_ADDRESS}:{port}", f"http://localhost:{port}"})

    def url_with_token(self) -> str:
        """The URL the operator opens. The SPA reads the token from the query string, keeps it
        in memory, and strips it from the visible URL (§8.2.2)."""
        return f"{self.origin}/?t={quote(self.settings.token, safe='')}"

    def server_close(self) -> None:
        try:
            self.upstream.close()
        finally:
            super().server_close()


def build_server(
    settings: DashboardSettings,
    *,
    port: int = 0,
    signer: RequestSigner,
    transport: httpx.BaseTransport | None = None,
    log_stream: Any | None = None,
) -> DashboardServer:
    """Bind the server. ``port=0`` asks the OS for an ephemeral port (§8.2.5)."""
    return DashboardServer(
        settings, port=port, signer=signer, transport=transport, log_stream=log_stream
    )


def new_token() -> str:
    """§8.2.2 — 32 bytes of CSPRNG output per launch, never persisted anywhere."""
    return secrets.token_urlsafe(TOKEN_NBYTES)


# --- request handling -------------------------------------------------------------------------


class _Refusal(Exception):
    """A request that must not be served, with the status and sentence to answer with."""

    def __init__(self, status: HTTPStatus, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class _DashboardHandler(BaseHTTPRequestHandler):
    """One request. Every path runs the §8.2 checks before it does anything useful."""

    server: DashboardServer  # narrowed from BaseServer for the type checker
    server_version = f"forge-dashboard/{__version__}"
    # Hide the Python version: it is free reconnaissance and tells the browser nothing.
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # --- entry points ---------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler's dispatch convention
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:  # noqa: N802
        # No CORS, by design (§6, §8.2.4). Answering a preflight at all would be the first
        # step towards letting a page talk to this server.
        self._dispatch("OPTIONS")

    # --- the pipeline ---------------------------------------------------------------------

    def _dispatch(self, method: str) -> None:
        try:
            # Read the body first, always: with keep-alive an unread body would be parsed as
            # the next request line on this connection.
            body = self._read_body()
            self._check_host()
            self._check_origin()
            path = self._safe_path()
            if path.startswith(_API_PREFIX + "/") or path == _API_PREFIX:
                self._require_token()
                self._proxy(method, path, body)
                return
            if path == _LOCAL_CONFIG_PATH:
                self._require_token()
                self._require_method(method, "GET")
                self._send_json(HTTPStatus.OK, self.server.settings.local_config())
                return
            self._serve_static(method, path)
        except _Refusal as refusal:
            self._send_error_json(refusal.status, refusal.code, refusal.message)
        except (BrokenPipeError, ConnectionResetError):
            # The browser navigated away mid-response. Not an error, and not worth a line.
            self.close_connection = True
        except Exception as exc:  # noqa: BLE001 - a bug must not become a stack trace
            # socketserver's default would print a traceback and drop the connection. Neither
            # the browser nor the terminal needs the internals, so this reports the type only.
            self._log(f"error: {type(exc).__name__} handling {self.command}")
            self.close_connection = True
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "LocalServerError",
                "The local dashboard server failed to handle this request.",
            )

    def _check_host(self) -> None:
        """§8.2.3 — the DNS-rebinding defence."""
        host = self.headers.get("Host", "")
        if host not in self.server.allowed_hosts:
            raise _Refusal(
                HTTPStatus.FORBIDDEN,
                "ForbiddenHost",
                "This server only answers to "
                f"{' or '.join(sorted(self.server.allowed_hosts))}. A request arriving with a "
                "different Host is how DNS rebinding reaches a localhost service, so it is "
                "refused.",
            )

    def _check_origin(self) -> None:
        """§8.2.4 — a present-but-foreign Origin is refused, and no CORS header is ever sent."""
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.allowed_origins:
            raise _Refusal(
                HTTPStatus.FORBIDDEN,
                "ForbiddenOrigin",
                "Cross-origin requests are refused and this server emits no CORS headers.",
            )

    def _require_token(self) -> None:
        """§8.2.2 — constant-time comparison, so a wrong token leaks no timing information.

        Compared as bytes: a header is latin-1 decoded by ``http.client``, and
        ``compare_digest`` rejects a non-ASCII ``str`` outright rather than returning False.
        """
        supplied = (self.headers.get(TOKEN_HEADER) or "").encode("latin-1", "replace")
        if not secrets.compare_digest(supplied, self.server.settings.token.encode()):
            raise _Refusal(
                HTTPStatus.FORBIDDEN,
                "MissingLocalToken",
                f"A valid {TOKEN_HEADER} header is required. Open the URL `forge dashboard` "
                "printed, which carries this launch's token.",
            )

    def _require_method(self, method: str, *allowed: str) -> None:
        if method not in allowed:
            raise _Refusal(
                HTTPStatus.METHOD_NOT_ALLOWED,
                "MethodNotAllowed",
                f"{method} is not allowed here.",
            )

    def _safe_path(self) -> str:
        """The request path, or a refusal (§8.2.6).

        Refuses an absolute URL (``GET http://host/...`` is legal HTTP and would otherwise let
        the caller choose the upstream), a protocol-relative path, and any ``..`` segment in
        either its raw or its percent-decoded form.
        """
        raw = self.path or ""
        split = urlsplit(raw)
        if split.scheme or split.netloc or raw.startswith("//") or "://" in raw:
            raise _Refusal(
                HTTPStatus.FORBIDDEN,
                "AbsoluteUrlRefused",
                "This proxy builds the upstream URL from the discovered API base and refuses "
                "an absolute URL in the request target.",
            )
        path = split.path
        decoded = unquote(path)
        if not path.startswith("/"):
            raise _Refusal(
                HTTPStatus.BAD_REQUEST, "BadRequestTarget", "The request target must be a path."
            )
        if ".." in path or ".." in decoded or "\\" in decoded or "\x00" in decoded:
            raise _Refusal(
                HTTPStatus.FORBIDDEN,
                "PathTraversalRefused",
                "Path traversal is refused.",
            )
        return decoded

    def _query(self) -> str:
        return urlsplit(self.path or "").query

    def _read_body(self) -> bytes:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return b""
        try:
            length = int(length_header)
        except ValueError as exc:
            raise _Refusal(
                HTTPStatus.BAD_REQUEST, "BadContentLength", "Content-Length is not a number."
            ) from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            # The body is deliberately left unread, so this connection cannot be reused: the
            # unread bytes would be parsed as the next request line on it.
            self.close_connection = True
            raise _Refusal(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "BodyTooLarge",
                f"Request bodies are capped at {_MAX_BODY_BYTES} bytes.",
            )
        return self.rfile.read(length)

    # --- static bundle (CONTRACT §8.1) ----------------------------------------------------

    def _serve_static(self, method: str, path: str) -> None:
        self._require_method(method, "GET", "HEAD")
        settings = self.server.settings
        if path == "/":
            self._send_file(settings.index, head_only=method == "HEAD")
            return
        if path.startswith(f"/{ASSETS_DIR_NAME}/"):
            self._send_file(
                self._asset_path(path[len(ASSETS_DIR_NAME) + 2 :]), head_only=method == "HEAD"
            )
            return
        raise _Refusal(
            HTTPStatus.NOT_FOUND,
            "NotFound",
            f"{path} is not served. This server exposes /, /{ASSETS_DIR_NAME}/*, "
            f"{_LOCAL_CONFIG_PATH} and {_API_PREFIX}/* only (docs/CONTRACT.md §8.1).",
        )

    def _asset_path(self, relative: str) -> Path:
        segments = relative.split("/")
        if (
            not relative
            or len(segments) > _MAX_ASSET_DEPTH
            or not all(_ASSET_SEGMENT.fullmatch(segment) for segment in segments)
        ):
            raise _Refusal(HTTPStatus.NOT_FOUND, "NotFound", "No such asset.")
        assets = self.server.settings.assets
        candidate = assets.joinpath(*segments)
        # Second traversal defence: resolve() collapses anything the pattern missed and
        # follows symlinks, so a link planted inside the bundle cannot escape it either.
        resolved = candidate.resolve()
        if not resolved.is_relative_to(assets.resolve()) or not resolved.is_file():
            raise _Refusal(HTTPStatus.NOT_FOUND, "NotFound", "No such asset.")
        return resolved

    def _send_file(self, path: Path, *, head_only: bool = False) -> None:
        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise _Refusal(
                HTTPStatus.NOT_FOUND, "NotFound", "That file is not in the bundle."
            ) from exc
        self._respond(
            HTTPStatus.OK,
            payload,
            _CONTENT_TYPES.get(path.suffix.lower(), _DEFAULT_CONTENT_TYPE),
            head_only=head_only,
        )

    # --- signing proxy (CONTRACT §8.1, §8.2.6) --------------------------------------------

    def _proxy(self, method: str, path: str, body: bytes) -> None:
        upstream_path = path[len(_API_PREFIX) :] or "/"
        if not any(
            route_method == method and pattern.fullmatch(upstream_path)
            for route_method, pattern in _API_ROUTES
        ):
            raise _Refusal(
                HTTPStatus.FORBIDDEN,
                "RouteNotAllowed",
                f"{method} {upstream_path} is not one of the API routes this proxy forwards "
                "(docs/CONTRACT.md §6). Only those are signed.",
            )

        settings = self.server.settings
        query = self._query()
        url = settings.api_url.rstrip("/") + upstream_path + (f"?{query}" if query else "")
        headers = {"Accept": _JSON_CONTENT_TYPE}
        if body:
            headers["Content-Type"] = _JSON_CONTENT_TYPE

        request = self.server.upstream.build_request(
            method, url, content=body or None, headers=headers
        )
        try:
            # Signed after the request is final, and never logged (§8.2.7).
            request.headers.update(
                self.server.signer.sign(request.method, str(request.url), body)
            )
        except AuthError as exc:
            raise _Refusal(
                HTTPStatus.SERVICE_UNAVAILABLE, "CredentialsUnavailable", str(exc)
            ) from exc

        try:
            response = self.server.upstream.send(request)
        except httpx.TimeoutException as exc:
            raise _Refusal(
                HTTPStatus.GATEWAY_TIMEOUT,
                "UpstreamTimeout",
                f"{method} {upstream_path} timed out upstream.",
            ) from exc
        except httpx.HTTPError as exc:
            raise _Refusal(
                HTTPStatus.BAD_GATEWAY,
                "UpstreamUnreachable",
                f"Could not reach the API ({type(exc).__name__}).",
            ) from exc

        self._respond(
            response.status_code,
            response.content,
            response.headers.get("content-type", _JSON_CONTENT_TYPE),
        )

    # --- responses ------------------------------------------------------------------------

    def _send_json(self, status: int, payload: Any) -> None:
        self._respond(status, jsonlib.dumps(payload).encode(), _JSON_CONTENT_TYPE)

    def _send_error_json(self, status: int, code: str, message: str) -> None:
        # Same error envelope as the API (§6), so the SPA has one shape to render.
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _respond(
        self, status: int, payload: bytes, content_type: str, *, head_only: bool = False
    ) -> None:
        """The single exit for every response — which is how "no CORS headers, ever" holds.

        There is deliberately no parameter for extra headers: a future edit that wants to send
        ``Access-Control-Allow-Origin`` has to come through here and argue with §8.2.4.
        """
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # The SPA is the only client; nothing here may be framed by a page.
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        # What web/index.html promises: the bundle has no inline script or style, so a strict
        # policy costs nothing and turns any future injection of job/PR text into the DOM
        # (both are written by code running in a job) into a blocked request, not a script.
        self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    # --- logging (CONTRACT §8.2.7) --------------------------------------------------------

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        status = code.value if isinstance(code, HTTPStatus) else code
        # `self.requestline` holds the query string, and the first request's query string holds
        # the token — so the path is rebuilt from the parsed form instead.
        path = urlsplit(self.path or "").path
        self._log(f'"{self.command} {path}" {status}')

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        self._log("error: " + (format % args))

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        self._log(format % args)

    def _log(self, line: str) -> None:
        stream = self.server.log_stream
        if stream is None:
            return
        stream.write(_sanitize(line, self.server.settings.token) + "\n")
        stream.flush()


_QUERY_IN_TEXT: Final[re.Pattern[str]] = re.compile(r"\?[^\s\"']*")


def _sanitize(line: str, token: str) -> str:
    """Strip the token and any query string from a log line (§8.2.7).

    Belt and braces: the token is removed by value, *and* every query string is removed, so a
    stdlib log line built from the raw request line (``"GET /?t=... HTTP/1.1"``) cannot leak it
    either.
    """
    cleaned = _QUERY_IN_TEXT.sub("?<redacted>", line)
    if token:
        cleaned = cleaned.replace(token, "<redacted>")
    return cleaned


# --- the command ------------------------------------------------------------------------------


def run_dashboard(
    *,
    port: int = 0,
    open_browser: bool = True,
    app: str | None = None,
    stage: str | None = None,
    region: str | None = None,
    profile: str | None = None,
) -> None:
    """Entry point for ``forge dashboard``; always exits via :class:`typer.Exit`."""
    if not 0 <= port <= 65535:
        _print_error("error", f"--port must be between 0 and 65535, got {port}.")
        raise typer.Exit(EXIT_USAGE)

    # Checked before anything touches the network: a missing bundle is a packaging problem and
    # must not be reported after a credential or discovery error (§8.1).
    bundle = locate_bundle()
    if bundle is None:
        _print_error("error", BUNDLE_MISSING_MESSAGE)
        raise typer.Exit(EXIT_USAGE)

    config = resolve_config(app=app, stage=stage, region=region, profile=profile)
    signer = SigV4Signer(region=config.region, profile=config.profile)
    # Resolve credentials up front so a dead SSO session is one actionable line here instead of
    # a browser full of 503s. Raises AuthError, which `forge dashboard` maps to exit 3.
    signer.ensure_credentials()

    settings = DashboardSettings(
        app=config.app,
        stage=config.stage,
        region=config.region,
        api_url=config.api_url,
        bundle=bundle,
        token=new_token(),
    )
    try:
        server = build_server(settings, port=port, signer=signer, log_stream=sys.stderr)
    except OSError as exc:
        _print_error(
            "error",
            f"Could not bind {LOOPBACK_ADDRESS}:{port} ({exc}). Another process is most likely "
            "using that port — drop --port to let the OS pick a free one.",
        )
        raise typer.Exit(EXIT_USAGE) from exc

    _announce(server, config)
    if open_browser:
        # Failure is not worth an error: the URL is already on stdout.
        webbrowser.open(server.url_with_token())
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        _err.print("\n[yellow]Dashboard stopped.[/]")
        raise typer.Exit(EXIT_INTERRUPTED) from None
    finally:
        # Closing the listening socket is the whole job: the handler threads are daemons, so
        # nothing outlives the process. `shutdown()` is deliberately *not* called here — it
        # blocks until `serve_forever`'s loop acknowledges the request, which never happens on
        # a path where that loop is not currently running, and a Ctrl-C that hangs instead of
        # exiting is worse than a socket the kernel reclaims a moment later anyway.
        server.server_close()


def _announce(server: DashboardServer, config: ForgeCliConfig) -> None:
    url = server.url_with_token()
    _err.print(
        f"Dashboard for [bold]{config.app}/{config.stage}[/] on "
        f"[cyan]{server.origin}[/] (loopback only, ephemeral token).\n"
        f"  signing API calls to {config.api_url} with your own AWS credentials\n"
        "  Ctrl-C to stop"
    )
    # stdout, and with the token, so the operator can paste it into a browser that
    # `webbrowser.open` could not reach (a remote shell, WSL, a headless box with a tunnel).
    _write_line(url)


def serve_in_thread(server: DashboardServer) -> threading.Thread:
    """Run a built server on a daemon thread. Used by the tests, which drive the real server
    over a real loopback socket rather than mocking the handler."""
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    return thread

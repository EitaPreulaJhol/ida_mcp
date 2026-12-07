"""Trimmed MCP server over stdlib HTTP (adapted from zeromcp 1.3.0).

Provides McpServer / McpRpcRegistry / McpHttpRequestHandler implementing the
MCP Streamable HTTP transport (POST /mcp, GET /mcp SSE, DELETE /mcp) plus the
legacy SSE transport (GET /sse, POST /sse?session=) on top of
ThreadingHTTPServer, so no external ASGI/uvicorn dependency is required.
"""
import hashlib
import inspect
import json
import logging
import os
import queue
import secrets
import select
import socket
import sys
import threading
import time
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer, HTTPServer
from typing import Any, Callable
from urllib.parse import urlparse, parse_qs

from typing import get_type_hints, get_origin, get_args, Annotated, Literal, Union

try:  # Python 3.10+: ``X | None`` annotations have this origin.
    from types import UnionType as _UnionType
except ImportError:  # pragma: no cover - older runtimes only expose typing.Union
    _UnionType = None  # type: ignore[assignment,misc]

from .metrics import McpMetrics
from .jsonrpc import (
    JsonRpcRegistry,
    JsonRpcException,
    get_current_request_id,
    get_current_cancel_event,
    register_pending_request,
    unregister_pending_request,
    cancel_request,
    get_current_scope,
    set_current_scope,
)

logger = logging.getLogger(__name__)

# Errors raised when the peer goes away mid-request (client timeout,
# tab closed, agent cancelled). The slow-tool path hits this often:
# dispatch blocks in execute_sync while the client gives up, then
# wfile.write raises. These must never bubble to socketserver (which
# logs "Exception occurred during processing of request" with traceback).
_DISCONNECT_ERRORS = (BrokenPipeError, ConnectionResetError,
                      ConnectionAbortedError, OSError)


class _DisconnectQuietMixin:
    """ Silence client-disconnect noise, keep real bugs loud.

    NOTE: socketserver calls ``server.handle_error``, NOT
    ``handler.handle_error`` -- an override on the handler is dead code.
    This mixin must be applied to the HTTP server classes used in
    ``McpServer.serve``.
    """

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001, ANN202
        exc = sys.exc_info()[1]
        if exc is not None and isinstance(exc, _DISCONNECT_ERRORS):
            logger.debug("[MCP] client disconnected %s: %s", client_address, exc)
            return
        super().handle_error(request, client_address)  # type: ignore[misc]


class _McpThreadingHTTPServer(_DisconnectQuietMixin, ThreadingHTTPServer):
    """Threaded server with a hard cap on concurrent connections.

    ``ThreadingHTTPServer`` spawns one thread per accepted connection with no
    bound, so a local process can exhaust memory by opening sockets. Over the
    cap the connection gets a bare ``503`` and is closed on the accept thread,
    before any worker exists. The counter is decremented in
    ``shutdown_request()``, which socketserver calls exactly once per accepted
    request (including the rejected one).
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._active = 0
        self._active_lock = threading.Lock()

    def _cap(self) -> int:
        srv = getattr(self, "mcp_server", None)
        try:
            return int(getattr(srv, "max_connections", 0) or 0)
        except (TypeError, ValueError):
            return 0

    def process_request(self, request, client_address) -> None:  # noqa: ANN001
        cap = self._cap()
        with self._active_lock:
            self._active += 1
            over = cap > 0 and self._active > cap
        if over:
            logger.warning("[MCP] connection cap (%d) reached; refusing %s",
                           cap, client_address)
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\n"
                                b"Connection: close\r\n"
                                b"Content-Length: 0\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # No worker will own this request; release the slot ourselves.
            self.shutdown_request(request)
            raise

    def shutdown_request(self, request) -> None:  # noqa: ANN001
        try:
            super().shutdown_request(request)
        finally:
            with self._active_lock:
                self._active = max(0, self._active - 1)


class _McpHTTPServer(_DisconnectQuietMixin, HTTPServer):
    pass


# MCP protocol revisions this server speaks, newest first. initialize echoes
# the client's version when it is one of these and otherwise answers with
# the server's preferred one (spec: the client then decides whether to
# continue), instead of blindly echoing whatever string was sent.
SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
PREFERRED_PROTOCOL_VERSION = "2025-06-18"


def _parse_host_header(host_header: str | None) -> str | None:
    """Extract the hostname from a Host header (handles IPv6 + port)."""
    if not host_header:
        return None
    host_header = host_header.strip()
    if not host_header:
        return None
    if host_header.startswith("["):
        end = host_header.find("]")
        if end == -1:
            return None
        return host_header[1:end]
    # Strip port (but not for bare IPv6 without brackets — treat as-is).
    if host_header.count(":") == 1:
        return host_header.rsplit(":", 1)[0]
    return host_header


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.strip().lower()
    return host in ("localhost", "127.0.0.1", "::1")


def _host_header_allowed_for_bind(bound_host: str, host_header: str | None) -> bool:
    """Reject DNS-rebinding style Host headers when bound to loopback."""
    if host_header is None:
        return True
    host_name = _parse_host_header(host_header)
    if host_name is None:
        return False
    if not _is_loopback_host(bound_host):
        return True
    return _is_loopback_host(host_name)

# Thread-local storage for request-scoped state (e.g. unsafe flag).
_unsafe_per_thread = threading.local()

# Thread-local set of enabled extension groups, parsed per-request from
# ?ext= (e.g. ?ext=dbg). Empty/absent means no extension tools are visible.
_request_extensions = threading.local()

# Thread-local per-request auth token, parsed from the X-IDA-MCP-Token header.
# The legacy ?token= query param is accepted only on loopback binds and logs a
# deprecation warning; off-loopback it is refused so the secret cannot leak
# through URLs (proxy logs, browser history, reverse-proxy access logs).
# Checked against McpServer.auth_token before any unsafe/extension tool is
# listed or called (see McpServer._auth_ok).
_request_auth = threading.local()

# Current tools/call progress token (from params._meta.progressToken).  It is
# set by _mcp_tools_call on the HTTP worker thread; tools that run in a
# two-phase worker (survey_binary/callgraph/signatures) can publish progress
# with McpServer.report_progress().
_progress_ctx = threading.local()


def _enabled_extension_groups() -> set[str]:
    return getattr(_request_extensions, "groups", set()) or set()


try:
    from ..profiles import get_profile as _get_profile_fn
    from ..profiles import list_profiles as _list_profiles_fn
except ImportError:  # standalone zeromcp use (tests) without the ida_mcp package
    _get_profile_fn = None  # type: ignore[assignment]
    _list_profiles_fn = None  # type: ignore[assignment]

# Thread-local active profile: (name, tool-set or None). None set = unknown
# or absent profile -> no filtering (fail-open, documented).
_request_profile = threading.local()


def _active_profile() -> tuple[str | None, set[str] | None]:
    return getattr(_request_profile, "current", (None, None))


def _unknown_profile() -> str | None:
    """The ?profile= value that was requested but does not exist (or None)."""
    return getattr(_request_profile, "unknown", None)


def _unknown_profile_error(name: str) -> str:
    """Reject an unknown profile instead of silently disabling the filter.

    Before this, a typo (``?profile=readonyl``) made ``get_profile()`` return
    None, which the gates read as "no filtering": the client silently got
    every safe tool instead of the requested 16. Naming the valid profiles
    makes the mistake self-correcting for an agent.
    """
    available = ""
    if _list_profiles_fn is not None:
        try:
            available = ", ".join(sorted(_list_profiles_fn()))
        except Exception:
            available = ""
    msg = f"Unknown profile '{name}'."
    if available:
        msg += f" Available profiles: {available}."
    return msg + " Drop ?profile= to use the whole (safe) tool set."


_QUIET_UNRAISABLE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


def _install_unraisable_hook() -> None:
    """Suppress ConnectionResetError / BrokenPipeError from background threads.

    The SSE keep-alive stream runs in its own thread, and a peer closing the
    connection during the sleep can surface ConnectionResetError in Python's
    unraisable hook after the thread has already exited. The per-write
    try/except in ``do_GET`` catches it at the source; this hook is a
    belt-and-suspenders fallback.

    Everything else is forwarded to the hook that was installed before ours
    (IDA's, pytest's, or the default), never to ``sys.unraisablehook`` itself
    (that is *this* hook -> infinite recursion). Installed by ``serve()``,
    not at import, so merely importing zeromcp does not touch the host
    process; idempotent across restarts and package reloads.
    """
    current = sys.unraisablehook
    if getattr(current, "_ida_mcp_quiet", False):
        prev = getattr(current, "_ida_mcp_prev", sys.__unraisablehook__)
    else:
        prev = current

    def _silent_unraisable(unraisable) -> None:
        if isinstance(unraisable.exc_value, _QUIET_UNRAISABLE):
            return  # silent
        prev(unraisable)

    setattr(_silent_unraisable, "_ida_mcp_quiet", True)
    setattr(_silent_unraisable, "_ida_mcp_prev", prev)
    sys.unraisablehook = _silent_unraisable


def _uninstall_unraisable_hook() -> None:
    """Restore the previous hook, but only if ours is still the active one."""
    current = sys.unraisablehook
    if getattr(current, "_ida_mcp_quiet", False):
        sys.unraisablehook = getattr(current, "_ida_mcp_prev", sys.__unraisablehook__)


class McpToolError(Exception):
    def __init__(self, message: str):
        super().__init__(message)


class _McpSseConnection:
    """One legacy-SSE GET stream (server -> client events)."""

    def __init__(self, wfile) -> None:
        self.session_id = str(uuid.uuid4())
        self._wfile = wfile
        self.alive = True
        self._lock = threading.Lock()

    def send_event(self, event: str, data: Any) -> bool:
        payload = (f"event: {event}\n"
                   f"data: {json.dumps(data, separators=(',', ':'))}\n\n")
        try:
            with self._lock:
                if not self.alive:
                    return False
                self._wfile.write(payload.encode("utf-8"))
                self._wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError,
                ConnectionAbortedError, OSError):
            self.alive = False
            return False


class _McpHttpStream:
    """Queued server->client SSE stream for GET /mcp (Streamable HTTP).

    ``report_progress`` can run on the IDA main thread, so events are queued
    and written by the stream's own handler thread; a blocking socket write
    must never freeze IDA.
    """

    def __init__(self) -> None:
        self.queue: queue.Queue = queue.Queue(maxsize=256)
        self.alive = True

    def send_event(self, payload) -> bool:
        if not self.alive:
            return False
        try:
            self.queue.put_nowait(payload)
            return True
        except queue.Full:
            return False

    def close(self) -> None:
        self.alive = False
        try:
            self.queue.put_nowait(None)
        except queue.Full:
            pass


class McpRpcRegistry(JsonRpcRegistry):
    """JSON-RPC registry with custom error handling for MCP tools."""

    def map_exception(self, e: Exception):
        if isinstance(e, McpToolError):
            return {"code": -32000, "message": e.args[0] or "MCP Tool Error"}
        return super().map_exception(e)


class McpHttpRequestHandler(BaseHTTPRequestHandler):
    server_version = "ida-mcp/1.0"
    protocol_version = "HTTP/1.1"

    def __init__(self, request, client_address, server):
        self.mcp_server: "McpServer" = getattr(server, "mcp_server")
        super().__init__(request, client_address, server)

    def log_message(self, format, *args):
        pass

    def _safe_send_error(self, *args, **kwargs) -> None:
        """ send_error that never raises on a dead peer. """
        try:
            self.send_error(*args, **kwargs)
        except _DISCONNECT_ERRORS:
            logger.debug("[MCP] send_error suppressed (peer gone)")
        except Exception:
            logger.exception("[MCP] send_error failed")

    def _get_query_param(self, path: str, param: str, default: str = "") -> str:
        """Get a single query parameter value from the path."""
        return parse_qs(urlparse(path).query).get(param, [default])[0]

    def _parse_extensions(self, path: str) -> set[str]:
        ext_param = self._get_query_param(path, "ext")
        if not ext_param:
            return set()
        return {e.strip() for e in ext_param.split(",") if e.strip()}

    def send_cors_headers(self, *, preflight: bool = False) -> None:
        origin = self.headers.get("Origin", "")
        if not self.mcp_server._origin_allowed(origin):
            return
        self.send_header("Access-Control-Allow-Origin", origin)
        if preflight:
            self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS, DELETE")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Accept, X-Requested-With, Mcp-Session-Id, Mcp-Protocol-Version, "
                "X-IDA-MCP-Token",
            )

    def _request_token(self, *, allow_query: bool = True) -> str | None:
        """Auth token for this request, preferring the header.

        ``?token=`` is legacy: it is accepted only when ``allow_query`` is
        true (loopback binds) and records a one-time deprecation warning.
        """
        token = self.headers.get("X-IDA-MCP-Token", "").strip()
        if token:
            return token
        if not allow_query:
            return None
        token = self._get_query_param(self.path, "token", "").strip()
        if token:
            self.mcp_server._note_query_token()
        return token or None

    def _check_api_request(self, *, preflight: bool = False) -> bool:
        """Block browser traffic that violates the configured origin policy.

        Browsers can bypass passive CORS-only defenses during DNS rebinding
        because same-origin requests do not need CORS. Rejecting unexpected Host
        and Origin headers closes that gap while keeping direct clients working.

        Off loopback (e.g. IDA_MCP_HOST=0.0.0.0) the Host check cannot apply
        and the network can reach the server, so when auth is enabled EVERY
        request must carry the token, not only unsafe/extension calls.
        CORS preflights are exempt: browsers never attach custom headers to
        them, and they reach no tool.
        """
        bound_host = str(self.server.server_address[0])  # type: ignore[index]
        loopback = _is_loopback_host(bound_host)
        if not _host_header_allowed_for_bind(bound_host, self.headers.get("Host")):
            self._safe_send_error(403, "Invalid Host")
            return False
        origin = self.headers.get("Origin", "")
        if origin and not self.mcp_server._origin_allowed(origin):
            self._safe_send_error(403, "Invalid Origin")
            return False
        if (not preflight
                and (not loopback or self.mcp_server.require_token)
                and not self.mcp_server._token_matches(
                    self._request_token(allow_query=loopback))):
            where = ("bound off-loopback" if not loopback
                     else "running with IDA_MCP_REQUIRE_TOKEN")
            if not loopback and self._get_query_param(self.path, "token", ""):
                detail = ("query-string tokens are not accepted off-loopback "
                          "(URLs leak into logs and history); send the token "
                          "as the X-IDA-MCP-Token header")
            else:
                detail = ("send the token printed in IDA's Output window as "
                          "the X-IDA-MCP-Token header (?token= is loopback-only "
                          "and deprecated)")
            self._safe_send_error(
                401, "Auth token required",
                f"This server is {where}: {detail}.")
            return False
        return True

    def do_OPTIONS(self):
        if not self._check_api_request(preflight=True):
            return
        try:
            self.send_response(204)
            self.send_cors_headers(preflight=True)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except _DISCONNECT_ERRORS:
            logger.debug("[MCP] OPTIONS reply suppressed (client gone)")

    def _parse_request_flags(self, scope: str | None = None) -> None:
        """Parse per-request ?unsafe= / ?ext= / ?profile= / token into thread-locals.

        ``scope`` is the transport session this request belongs to; it scopes
        request-id bookkeeping so cancellations cannot cross sessions.
        """
        set_current_scope(scope)
        _unsafe_per_thread.allowed = (
            self._get_query_param(self.path, "unsafe", "false").strip().lower() == "true"
        )
        _request_extensions.groups = self._parse_extensions(self.path)
        bound_host = str(self.server.server_address[0])  # type: ignore[index]
        _request_auth.token = self._request_token(
            allow_query=_is_loopback_host(bound_host))
        profile_name = self._get_query_param(self.path, "profile", "").strip().lower()
        profile_set = None
        if profile_name and _get_profile_fn is not None:
            try:
                profile_set = _get_profile_fn(profile_name)
            except Exception:
                profile_set = None
        _request_profile.current = (profile_name or None, profile_set)
        # A profile that was asked for but does not exist is a client error,
        # not "no filtering" (see _unknown_profile_error).
        _request_profile.unknown = (
            profile_name
            if profile_name and _get_profile_fn is not None and profile_set is None
            else None)

    def _read_body(self) -> bytes | None:
        """Read the POST body honoring limits, chunked framing and encoding."""
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            raw = self._read_chunked()
            if raw is None:
                # Framing is broken; do not try to parse the rest of this
                # connection as a new request.
                self.close_connection = True
                self._safe_send_error(400, "Malformed chunked body")
                return None
        else:
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                content_length = 0
            if content_length > self.mcp_server.post_body_limit:
                # The body was not read; close the connection so its bytes
                # cannot be interpreted as the next (smuggled) request.
                self.close_connection = True
                self._safe_send_error(
                    413,
                    f"Payload Too Large: exceeds {self.mcp_server.post_body_limit} bytes",
                )
                return None
            raw = self.rfile.read(content_length) if content_length > 0 else b""
        if len(raw) > self.mcp_server.post_body_limit:
            self.close_connection = True
            self._safe_send_error(
                413,
                f"Payload Too Large: exceeds {self.mcp_server.post_body_limit} bytes",
            )
            return None
        return self._decompress_body(raw)

    def _read_chunked(self) -> bytes | None:
        """Read a chunked body; returns None on malformed framing."""
        body = b""
        limit = self.mcp_server.post_body_limit
        while True:
            line = self.rfile.readline(1024).split(b";")[0].strip()
            # Strict hex only: int(x, 16) also accepts "-1" / "+f" / "0x1f" /
            # "1_0", and a negative size would turn into rfile.read(-1)
            # (read-until-EOF), bypassing post_body_limit entirely.
            if not line or line.strip(b"0123456789abcdefABCDEF"):
                return None
            chunk_size = int(line, 16)
            if chunk_size == 0:
                while self.rfile.readline().strip():
                    pass  # consume trailers
                break
            body += self.rfile.read(min(chunk_size, limit + 1 - len(body)))
            if len(body) > limit:
                return body
            self.rfile.readline()  # consume trailing CRLF
        return body

    def _decompress_body(self, data: bytes) -> bytes | None:
        encoding = self.headers.get("Content-Encoding", "").lower().strip()
        if not encoding:
            return data
        # Bound the *decompressed* size too: post_body_limit is checked on the
        # compressed bytes, and a ~1 MiB gzip bomb inflates to 1 GiB.
        limit = self.mcp_server.post_body_limit
        try:
            if encoding in ("gzip", "x-gzip"):
                out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, limit + 1)
            elif encoding == "deflate":
                try:
                    out = zlib.decompressobj(zlib.MAX_WBITS).decompress(data, limit + 1)
                except zlib.error:
                    out = zlib.decompressobj(-zlib.MAX_WBITS).decompress(data, limit + 1)
            else:
                return data
        except Exception:
            self._safe_send_error(400, "Bad Content-Encoding")
            return None
        if len(out) > limit:
            # The compressed stream may still have unread input; close rather
            # than leave it to be parsed as a pipelined request.
            self.close_connection = True
            self._safe_send_error(413, f"Payload Too Large: exceeds {limit} bytes")
            return None
        return out

    def do_POST(self):
        if not self._check_api_request():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/mcp":
            self._handle_mcp_post()
        elif parsed.path == "/sse":
            self._handle_sse_post()
        else:
            self._safe_send_error(404)

    def _send_unknown_session(self, session_id: str) -> None:
        """404 for an Mcp-Session-Id this server never issued.

        The Streamable HTTP spec makes 404 the signal for "the session is gone,
        initialize again"; the body repeats that in words for humans.
        """
        try:
            data = json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32001,
                    "message": (f"Unknown or expired session id {session_id!r}; "
                                f"send initialize to start a new session."),
                },
            }).encode("utf-8")
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
        except _DISCONNECT_ERRORS:
            logger.debug("[MCP] session 404 reply suppressed (client gone)")

    def _handle_mcp_post(self) -> None:
        self._parse_request_flags(scope=self.headers.get("Mcp-Session-Id"))
        raw = self._read_body()
        if raw is None:
            return
        body = raw if raw else b"{}"
        mcp_session_id = self.headers.get("Mcp-Session-Id")
        try:
            request = json.loads(body.decode("utf-8"))
        except Exception:
            # Let the registry produce the spec'd -32700 Parse error (it
            # re-parses bytes) instead of masking it as -32600 via {}.
            request = None
        is_initialize = (isinstance(request, dict)
                         and request.get("method") == "initialize")
        # A session id we did not issue (stale, expired, pruned, or from a
        # previous IDA run) means "re-initialize": 404, as the spec requires.
        # initialize establishes the session, so it is exempt (otherwise a
        # client holding a stale id could never recover).
        if (mcp_session_id and not is_initialize
                and not self.mcp_server.has_http_session(mcp_session_id)):
            self._send_unknown_session(mcp_session_id)
            return
        if request is None:
            response = self.mcp_server.registry.dispatch(body)
        else:
            response = self.mcp_server.registry.dispatch(request)

        # Session management: create a session id on initialize.
        # (A batch array is answered by dispatch() as invalid-request.)
        if isinstance(request, dict) and request.get("method") == "initialize":
            sid = str(uuid.uuid4())
            self.mcp_server.register_http_session(sid)
            mcp_session_id = sid

        def send(status: int, payload: Any) -> None:
            # The client may have timed out while dispatch() was blocked
            # on the IDA main thread. Every socket op below can then
            # raise BrokenPipe/ConnectionReset -> swallow, never let it
            # reach socketserver (which logs a traceback per request).
            try:
                data = json.dumps(payload).encode("utf-8") if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                if mcp_session_id is not None:
                    self.send_header("Mcp-Session-Id", mcp_session_id)
                self.send_cors_headers()
                self.end_headers()
                if data:
                    self.wfile.write(data)
                    self.wfile.flush()
            except _DISCONNECT_ERRORS:
                logger.debug("[MCP] POST reply suppressed (client gone)")
                return

        if response is None:
            send(202, None)
        else:
            send(200, response)

    def _handle_sse_post(self) -> None:
        """Legacy SSE message post: dispatch and reply on the GET stream."""
        query = parse_qs(urlparse(self.path).query)
        session_id = query.get("session", [None])[0]  # type: ignore[list-item]
        if session_id is None:
            self._safe_send_error(400, "Missing ?session for SSE POST")
            return
        with self.mcp_server._sse_lock:
            conn = self.mcp_server._sse_connections.get(session_id)
        if conn is None or not conn.alive:
            self._safe_send_error(400, f"No active SSE connection for session {session_id}")
            return
        self._parse_request_flags(scope=f"sse:{session_id}")
        raw = self._read_body()
        if raw is None:
            return
        response = self.mcp_server.registry.dispatch(raw if raw else b"{}")
        if response is not None:
            conn.send_event("message", response)
        try:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_cors_headers()
            self.end_headers()
        except _DISCONNECT_ERRORS:
            logger.debug("[MCP] SSE POST ack suppressed (client gone)")
            return

    def do_GET(self):
        if not self._check_api_request():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/mcp":
            self._handle_mcp_get()
        elif parsed.path == "/sse":
            self._handle_sse_get()
        else:
            self.send_error(404)

    def _handle_mcp_get(self) -> None:
        # Streamable HTTP SSE stream (server -> client notifications).
        # This response has no Content-Length and is delimited by EOF.  Mark
        # the connection single-use so BaseHTTPRequestHandler does not keep it
        # open for another request after the stream loop ends (clients would
        # never see EOF and would hang after stop()/close_instance).
        self.close_connection = True
        session_id = self.headers.get("Mcp-Session-Id")
        if session_id and not self.mcp_server.has_http_session(session_id):
            # Opening a stream for a dead session is a stale client: tell it to
            # re-initialize instead of accepting a stream nobody will route to.
            self._send_unknown_session(session_id)
            return
        # Register the queue *before* announcing the stream. The client may
        # send a tools/call immediately after reading ": connected"; if the
        # tool reports progress in that window, registering afterwards would
        # drop the notification (observed as a flaky progress_test timeout).
        stream = None
        if session_id:
            stream = _McpHttpStream()
            self.mcp_server.register_http_stream(session_id, stream)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
        except _DISCONNECT_ERRORS:
            if stream is not None and session_id:
                self.mcp_server.unregister_http_stream(session_id, stream)
            logger.debug("[MCP] GET /mcp headers suppressed (client gone)")
            return
        sock = self.connection
        last_ping = time.monotonic()
        try:
            while (self.mcp_server._running
                   and (stream is None or stream.alive)):
                if stream is not None:
                    try:
                        payload = stream.queue.get(timeout=0.2)
                    except queue.Empty:
                        payload = False
                    if payload is None:
                        break
                    if payload is not False:
                        try:
                            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                            self.wfile.write(b"event: message\ndata: " + data + b"\n\n")
                            self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError,
                                ConnectionAbortedError, OSError):
                            break
                # Prompt disconnect detection: the kernel reports FIN/RST
                # as readability; without this we only notice the peer is
                # gone on the next 15 s ping write.
                if sock is not None:
                    try:
                        readable, _, _ = select.select(
                            [sock], [], [], 0.2 if stream is not None else 1.0)
                        if readable and sock.recv(1, socket.MSG_PEEK) == b"":
                            break
                    except (OSError, socket.error, ConnectionResetError,
                            BrokenPipeError):
                        break
                if time.monotonic() - last_ping >= 15:
                    try:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError,
                            ConnectionAbortedError, OSError):
                        break
                    last_ping = time.monotonic()
        except (BrokenPipeError, ConnectionResetError,
                ConnectionAbortedError, OSError):
            pass
        finally:
            if stream is not None and session_id:
                self.mcp_server.unregister_http_stream(session_id, stream)
        try:
            self.wfile.flush()
        except Exception:
            pass

    def _handle_sse_get(self) -> None:
        # Legacy SSE transport: client GETs /sse, receives an `endpoint`
        # event with its session id, then POSTs to /sse?session=<id>.
        # No Content-Length: the stream ends at EOF, so close the connection
        # when the handler returns instead of keeping it alive.
        self.close_connection = True
        conn = _McpSseConnection(self.wfile)
        with self.mcp_server._sse_lock:
            self.mcp_server._sse_connections[conn.session_id] = conn
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_cors_headers()
            self.end_headers()
            if not conn.send_event("endpoint", f"/sse?session={conn.session_id}"):
                return
            sock = self.connection
            if sock is not None:
                try:
                    sock.settimeout(1.0)
                except OSError:
                    pass
            last_ping = time.monotonic()
            while conn.alive and self.mcp_server._running:
                if sock is not None:
                    try:
                        readable, _, _ = select.select([sock], [], [], 1.0)
                        if readable and sock.recv(1, socket.MSG_PEEK) == b"":
                            break
                    except (OSError, socket.error, ConnectionResetError,
                            BrokenPipeError):
                        break
                else:
                    time.sleep(1)
                if time.monotonic() - last_ping > 30:
                    if not conn.send_event("ping", {}):
                        break
                    last_ping = time.monotonic()
        finally:
            conn.alive = False
            with self.mcp_server._sse_lock:
                self.mcp_server._sse_connections.pop(conn.session_id, None)

    def do_DELETE(self):
        if not self._check_api_request():
            return
        try:
            parsed = urlparse(self.path)
            if parsed.path == "/sse":
                query = parse_qs(parsed.query)
                session_values = query.get("session")
                session_id = session_values[0] if session_values else None
                if session_id is not None:
                    with self.mcp_server._sse_lock:
                        conn = self.mcp_server._sse_connections.pop(session_id, None)
                    if conn is not None:
                        conn.alive = False
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.send_cors_headers()
                self.end_headers()
                return
            if parsed.path != "/mcp":
                self._safe_send_error(404)
                return
            session_id = self.headers.get("Mcp-Session-Id")
            if session_id and not self.mcp_server.remove_http_session(session_id):
                self._send_unknown_session(session_id)
                return
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.send_cors_headers()
            self.end_headers()
        except _DISCONNECT_ERRORS:
            logger.debug("[MCP] DELETE reply suppressed (client gone)")


# Agents routinely quote numbers ("64") even when the schema says
# integer/boolean; the tool body then compares str with int and dies with
# "TypeError: '<=' not supported between instances of 'str' and 'int'"
# (cf. get_bytes/size). Normalize such scalars once, at the tools/call
# boundary, using each tool's own annotations as the source of truth.
_TRUE_LITERALS = frozenset({"true", "1", "yes", "y", "on"})
_FALSE_LITERALS = frozenset({"false", "0", "no", "n", "off"})


def _unwrap_annotation(annotation):
    """Reduce an annotation to ``(inner_type, enum_values, description)``.

    Peels ``Annotated[T, "desc", ...]`` (capturing the first string as a
    description), ``Optional[T]`` / ``T | None`` / ``Union[...]`` (keeping the
    single non-``None`` arm) and ``Literal[...]`` (capturing the allowed values
    as an enum and inferring the scalar type). ``inner_type`` is what drives
    the JSON-schema ``type``; ``enum_values``/``description`` are ``None`` when
    absent. Never raises — unknown shapes fall through unchanged.
    """
    desc = None
    enum_values = None
    if get_origin(annotation) is Annotated:
        args = get_args(annotation)
        if args:
            annotation = args[0]
            for extra in args[1:]:
                if isinstance(extra, str):
                    desc = extra
                    break
    # Optional[T] / T | None / Union[...] -> keep the non-None arm.
    if get_origin(annotation) is Union or (
            _UnionType is not None and isinstance(annotation, _UnionType)):
        non_none = [a for a in get_args(annotation) if a is not type(None)]
        if non_none:
            annotation = non_none[0]
    if get_origin(annotation) is Literal:
        enum_values = list(get_args(annotation))
        kinds = {type(v) for v in enum_values}
        annotation = kinds.pop() if len(kinds) == 1 else str
    return annotation, enum_values, desc


def _json_type_for(annotation) -> str:
    """Map a resolved Python type to a JSON-schema primitive type name."""
    if annotation is int:
        return "integer"
    if annotation is float:
        return "number"
    if annotation is bool:
        return "boolean"
    return "string"


def _json_safe_default(value) -> bool:
    """True if ``value`` is safe to emit verbatim as a JSON-schema default."""
    return isinstance(value, (str, int, float, bool, type(None)))


# Deprecated tool-argument spellings accepted for backwards compatibility.
# When a tool declares the canonical name and not the legacy one, the value is
# moved over before the call (see McpServer._apply_legacy_aliases). Tools that
# genuinely take a parameter of the legacy name (e.g. make_data's ``count``) are
# left untouched.
_LEGACY_ARG_ALIASES = {"count": "limit", "var_name": "name"}


# Tool error convention (see the per-tool docs / README): a tool reports a
# HARD failure by returning a JSON object with a non-empty top-level ``error``
# string. The MCP boundary promotes that to ``isError: true`` so clients can
# detect failures programmatically instead of string-matching the content.
# Deliberately NOT treated as failures: ``error: null`` (a success payload that
# carries the field), soft notes under a different key (e.g. ``warning``), and
# per-item errors nested inside a list/batch result (top-level is then a list).
def _parse_structured(result):
    """Best-effort parse of a tool result into structured form.

    Tool bodies return pre-serialized JSON strings; parse them back so a
    top-level ``error`` can be detected and ``structuredContent`` can carry the
    real object. Returns the parsed object, or the original value when it is
    not JSON text.
    """
    if isinstance(result, (dict, list)):
        return result
    if isinstance(result, str):
        try:
            return json.loads(result)
        except (ValueError, TypeError):
            return result
    return result


def _is_tool_error(parsed) -> bool:
    """True iff ``parsed`` is a dict with a non-empty top-level ``error`` str."""
    if isinstance(parsed, dict):
        err = parsed.get("error")
        return isinstance(err, str) and bool(err.strip())
    return False


_AUDIT_VALUE_MAX = 200
_AUDIT_BLOB_MAX = 2048


def _sanitize_audit_args(args) -> dict:
    """Shallow, size-bounded copy of tool args for the audit log.

    Each value is stringified and truncated (``execute_script`` code /
    ``py_eval`` expressions can be huge); the whole blob is capped too. Marks
    truncation with a trailing ellipsis so a reviewer knows it was clipped.
    """
    out: dict = {}
    if not isinstance(args, dict):
        return {"_args": str(args)[:_AUDIT_VALUE_MAX]}
    total = 0
    for k, v in args.items():
        try:
            s = v if isinstance(v, str) else json.dumps(v, default=str)
        except Exception:
            s = str(v)
        if len(s) > _AUDIT_VALUE_MAX:
            s = s[:_AUDIT_VALUE_MAX] + "\u2026"
        total += len(s)
        if total > _AUDIT_BLOB_MAX:
            out["_truncated"] = True
            break
        out[str(k)] = s
    return out


def _coerce_scalar(value, annotation):
    """Coerce a stringified JSON scalar to ``annotation`` (int/float/bool).

    Returns ``value`` untouched for non-strings, unsupported annotations and
    unparsable text, so the tool keeps reporting its own error message.
    """
    annotation, _enum, _desc = _unwrap_annotation(annotation)
    if not isinstance(value, str):
        return value
    text = value.strip()
    if annotation is bool:
        lowered = text.lower()
        if lowered in _TRUE_LITERALS:
            return True
        if lowered in _FALSE_LITERALS:
            return False
        return value
    if annotation is int:
        try:
            return int(text, 0)
        except (TypeError, ValueError):
            pass
        try:
            num = float(text)
        except (TypeError, ValueError):
            return value
        return int(num) if num.is_integer() else value
    if annotation is float:
        try:
            return float(text)
        except (TypeError, ValueError):
            return value
    return value




def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw, 0)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


class _ToolAdmission:
    """Bounded admission queue for IDA's single main thread.

    IDA tools are serialized by the main thread, but MCP clients routinely
    send several ``tools/call`` requests at once.  Rather than rejecting every
    call after the first with ``Server busy``, admit up to ``max_waiting``
    callers into a bounded queue and run them in arrival order.  A full queue
    (or a queue wait timeout) still returns ``busy``; ``allow_wait=False``
    preserves the old fail-fast behavior for resources.
    """

    def __init__(self, slots: int = 1, max_waiting: int = 8,
                 wait_sec: float = 15.0) -> None:
        self._cond = threading.Condition()
        self._slots = max(0, int(slots))
        self._max_waiting = max(0, int(max_waiting))
        self._wait_sec = max(0.0, float(wait_sec))
        self._active = 0
        self._waiting = 0

    def configure(self, slots, max_waiting, wait_sec) -> None:
        with self._cond:
            self._slots = max(0, int(slots))
            self._max_waiting = max(0, int(max_waiting))
            self._wait_sec = max(0.0, float(wait_sec))
            # Wake waiters on any resize: increasing slots admits more,
            # disabling (0) must release queued callers immediately.
            self._cond.notify_all()

    @property
    def waiting(self) -> int:
        with self._cond:
            return self._waiting

    def acquire(self, cancel_event=None, *, allow_wait: bool = True):
        """Return ``(admitted, waited_ms, reason, depth)``.

        ``reason`` is one of ``disabled``/``admitted``/``full``/``timeout``/
        ``cancelled``.  The caller releases with :meth:`release` only when
        ``admitted`` is True.
        """
        start = time.monotonic()
        with self._cond:
            if self._slots <= 0:
                return True, 0.0, "disabled", 0
            if self._active < self._slots:
                self._active += 1
                return True, 0.0, "admitted", 0
            if not allow_wait or self._max_waiting <= 0:
                return False, 0.0, "full", self._waiting
            if self._waiting >= self._max_waiting:
                return False, 0.0, "full", self._waiting

            self._waiting += 1
            try:
                deadline = start + self._wait_sec
                while self._active >= self._slots:
                    if self._slots <= 0:
                        return (True, (time.monotonic() - start) * 1000.0,
                                "disabled", self._waiting - 1)
                    if cancel_event is not None:
                        try:
                            cancelled = bool(cancel_event.is_set())
                        except Exception:
                            cancelled = False
                        if cancelled:
                            return (False, (time.monotonic() - start) * 1000.0,
                                    "cancelled", self._waiting - 1)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return (False, (time.monotonic() - start) * 1000.0,
                                "timeout", self._waiting - 1)
                    self._cond.wait(min(remaining, 0.25))
                self._active += 1
                return (True, (time.monotonic() - start) * 1000.0,
                        "admitted", self._waiting - 1)
            finally:
                self._waiting -= 1

    def release(self) -> None:
        with self._cond:
            self._active = max(0, self._active - 1)
            self._cond.notify()


class McpServer:
    def __init__(self, name: str, version: str = "1.0.0", *, extensions: dict | None = None):
        self.name = name
        self.version = version
        self.cors_allowed_origins = self.cors_localhost
        # Extra browser origins (full ``scheme://host:port``) trusted on top of
        # this endpoint's own origin. Set by the host from
        # IDA_MCP_CORS_ORIGINS; empty means same-origin only (cors_localhost).
        self.cors_allow_origins: set[str] = set()
        self.post_body_limit = 10 * 1024 * 1024
        self.tools = McpRpcRegistry()
        self.resources = McpRpcRegistry()
        self.prompts = McpRpcRegistry()
        # RFC 6570-style resource templates (advertised by
        # resources/templates/list). Each entry also names its backing tool so
        # it follows the same profile/unsafe/ext/token gates as a resource.
        self._resource_templates: list[dict] = []

        self._http_server: Any = None
        self._server_thread: Any = None
        self._running = False
        self._http_sessions: dict[str, float] = {}
        self._http_sessions_lock = threading.Lock()
        self.http_session_ttl_sec = 24 * 60 * 60
        self.http_session_max_count = 4096
        self._extensions_registry = extensions if extensions is not None else {}
        self._sse_connections: dict[str, _McpSseConnection] = {}
        self._sse_lock = threading.Lock()
        self._http_streams: dict[str, set] = {}
        self._http_streams_lock = threading.Lock()
        self.unsafe_tools: set[str] = set()
        # Auth token gating the dangerous surface (unsafe + extension tools).
        # None = auth disabled (loopback-only, legacy/open); when set, a request
        # must present the matching token (X-IDA-MCP-Token header; legacy
        # ?token= only on loopback) for unsafe/ext tools to be listed or
        # callable. Read-only tools are unaffected. Set by the host (see
        # server.start_server).
        self.auth_token: str | None = None
        # One-time warning for the legacy ?token= spelling (loopback only).
        self._query_token_warned = False
        # When True, EVERY request needs the token, loopback included (read-only
        # tools too), not just the unsafe/extension surface. Off by default:
        # the loopback read-only surface is open by design (see README).
        # Set by the host from IDA_MCP_REQUIRE_TOKEN (server.start_server).
        self.require_token: bool = False
        # Output backstop: a tool result whose text exceeds this many chars is
        # refused with an actionable isError instead of flooding the client's
        # context. 0 disables. Tweak via server.start_server / IDA_MCP_MAX_OUTPUT.
        self.max_output_chars: int = 512 * 1024
        # Introspection caches: tool signatures/hints never change after
        # registration, so ``get_type_hints`` + ``inspect.signature`` (and the
        # derived JSON schema) are computed once per tool instead of on every
        # tools/list and tools/call. Keyed by tool name.
        self._introspect_cache: dict[str, tuple] = {}
        self._schema_cache: dict[str, dict] = {}
        # Concurrency admission: IDA tools run serialized on the main thread,
        # so parallel tools/call requests wait in a bounded queue instead of
        # each extending the UI freeze. A full queue or expired wait returns a
        # retryable isError. tools/list and ping stay ungated (no IDA).
        # max_concurrent_tools=0/None disables admission entirely; assigning
        # N > 0 resizes the gate without invalidating in-flight releases.
        self.tool_queue_depth = _env_int("IDA_MCP_TOOL_QUEUE", 8)
        self.tool_queue_wait_sec = _env_float("IDA_MCP_TOOL_QUEUE_WAIT_SEC", 15.0)
        self._tool_gate: _ToolAdmission | None = None
        self._max_concurrent_tools: int | None = None
        self.max_concurrent_tools = 1
        # Transport limits (plan 15, item 15.3). max_connections caps how many
        # sockets the threaded server will serve at once (0 = no cap);
        # idle_timeout_sec closes a connection that sends no request (0 = off).
        self.max_connections = 64
        self.idle_timeout_sec = 30.0
        # Metrics own their own short-lived locks and bounded samples. Keep
        # them separate from transport/session state and never hold their locks
        # while dispatching tools or writing audit records.
        self._metrics = McpMetrics()
        # Optional audit trail of mutating (unsafe/ext) tool calls (item 08).
        # IDA_MCP_AUDIT=<path> appends JSONL; unset = disabled (default).
        self.audit_path: str | None = (os.environ.get("IDA_MCP_AUDIT", "").strip() or None)
        # IDA_MCP_AUDIT_FULL=1 also appends the *untruncated* args to
        # `<audit_path>.args.jsonl`: the main record keeps a short preview (plus
        # a hash for the script tools), which is useless for forensics.
        self.audit_full: bool = os.environ.get(
            "IDA_MCP_AUDIT_FULL", "").strip().lower() in ("1", "true", "yes")
        self.audit_max_bytes = _env_int("IDA_MCP_AUDIT_MAX_BYTES", 10 * 1024 * 1024)
        self.audit_max_files = _env_int("IDA_MCP_AUDIT_MAX_FILES", 3)
        self._audit_lock = threading.Lock()

        self.registry: JsonRpcRegistry = JsonRpcRegistry()
        # Unexpected exceptions return their full traceback to the client by
        # default (it helps agents self-correct). IDA_MCP_REDACT_ERRORS=1
        # sends only "Internal Error: <type>: <msg>" and logs the traceback
        # server-side instead (e.g. when untrusted clients can connect).
        self.redact_exceptions = os.environ.get(
            "IDA_MCP_REDACT_ERRORS", "").strip().lower() in ("1", "true", "yes")
        self.registry.methods["ping"] = self._mcp_ping
        self.registry.methods["initialize"] = self._mcp_initialize
        self.registry.methods["tools/list"] = self._mcp_tools_list
        self.registry.methods["tools/call"] = self._mcp_tools_call
        self.registry.methods["resources/list"] = self._mcp_resources_list
        self.registry.methods["resources/templates/list"] = self._mcp_resource_templates_list
        self.registry.methods["resources/read"] = self._mcp_resources_read
        self.registry.methods["prompts/list"] = self._mcp_prompts_list
        self.registry.methods["prompts/get"] = self._mcp_prompts_get
        self.registry.methods["notifications/initialized"] = self._mcp_notifications_initialized
        self.registry.methods["notifications/cancelled"] = self._mcp_notifications_cancelled

    # ---- concurrency gate ----
    @property
    def max_concurrent_tools(self) -> int | None:
        return self._max_concurrent_tools

    @max_concurrent_tools.setter
    def max_concurrent_tools(self, value: int | None) -> None:
        n = int(value or 0)
        self._max_concurrent_tools = value
        if self._tool_gate is None:
            self._tool_gate = _ToolAdmission(
                n, self.tool_queue_depth, self.tool_queue_wait_sec)
        else:
            # In-flight callers retain the admission object they acquired;
            # resizing only changes how many new callers it admits.
            self._tool_gate.configure(
                n, self.tool_queue_depth, self.tool_queue_wait_sec)

    def _admit_tool(self, cancel_event=None, *, allow_wait: bool = True):
        """Admit a main-thread call, optionally waiting in the bounded queue.

        Returns ``(admitted, gate_to_release, waited_ms, reason, depth)``.
        """
        gate = self._tool_gate
        if gate is None:
            return True, None, 0.0, "disabled", 0
        gate.configure(self._max_concurrent_tools or 0,
                       self.tool_queue_depth, self.tool_queue_wait_sec)
        admitted, waited_ms, reason, depth = gate.acquire(
            cancel_event, allow_wait=allow_wait)
        self._record_queue(waited_ms, reason)
        return admitted, (gate if admitted else None), waited_ms, reason, depth

    def _try_enter_gate(self) -> tuple[bool, _ToolAdmission | None]:
        """Non-blocking gate entry for resources (old fail-fast behavior)."""
        admitted, gate, _waited, _reason, _depth = self._admit_tool(
            None, allow_wait=False)
        return admitted, gate

    @property
    def redact_exceptions(self) -> bool:
        return self.tools.redact_exceptions

    @redact_exceptions.setter
    def redact_exceptions(self, value: bool) -> None:
        # One switch for every registry that can map an unexpected exception.
        for reg in (self.tools, self.resources, self.prompts, self.registry):
            reg.redact_exceptions = bool(value)

    # ---- decorators ----
    def tool(self, func: Callable) -> Callable:
        return self.tools.method(func)

    def resource(self, uri: str, *, name: str | None = None,
                 mime: str | None = None,
                 tool: str | None = None) -> Callable[[Callable], Callable]:
        """Register a resource reader.

        ``tool`` names the tool whose data the resource serves: the resource
        is then listed/readable only where that tool would be (profile,
        ``?unsafe=``, ``?ext=`` + token), so it can't widen the surface.
        """
        def decorator(func: Callable) -> Callable:
            setattr(func, "__resource_uri__", uri)
            if name:
                setattr(func, "__resource_name__", name)
            if mime:
                setattr(func, "__resource_mime__", mime)
            if tool:
                setattr(func, "__resource_tool__", tool)
            return self.resources.method(func)
        return decorator

    def add_resource_template(self, uri_template: str, *, name: str,
                              mime: str | None = None,
                              description: str = "",
                              tool: str | None = None) -> None:
        """Advertise a queryable resource template.

        The static resource registered for the same base URI does the actual
        reading; query parameters are passed to its reader as keyword
        arguments (see ``_mcp_resources_read``). ``tool`` applies the same
        access gates as ``resource(tool=...)``.
        """
        self._resource_templates.append({
            "uriTemplate": uri_template,
            "name": name,
            "mimeType": mime or "application/json",
            "description": description,
            "tool": tool,
        })

    def prompt(self, func: Callable) -> Callable:
        return self.prompts.method(func)

    # ---- hosting ----
    def serve(self, host: str, port: int, *, background: bool = True,
              request_handler: type = McpHttpRequestHandler) -> None:
        if self._running:
            logger.info("[MCP] Server already running")
            return
        assert issubclass(request_handler, McpHttpRequestHandler)
        # socketserver applies this to the socket in StreamRequestHandler.setup().
        # Set it explicitly (including None) so a previous server in the same
        # process cannot leak its idle timeout into this one.
        request_handler.timeout = (float(self.idle_timeout_sec)
                                   if self.idle_timeout_sec else None)
        self._http_server = (_McpThreadingHTTPServer if background else _McpHTTPServer)(
            (host, port), request_handler, bind_and_activate=False
        )
        # Client disconnects during slow tools used to leave zombie
        # request threads that blocked stop() and piled up on the IDA
        # main-thread queue. Daemonize them and bound the backlog.
        try:
            self._http_server.daemon_threads = True  # type: ignore[attr-defined]
        except Exception:
            pass
        try:
            self._http_server.request_queue_size = 32
        except Exception:
            pass
        if sys.platform == "win32":
            self._http_server.allow_reuse_address = False
            self._http_server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            self._http_server.allow_reuse_address = True
        setattr(self._http_server, "mcp_server", self)
        try:
            self._http_server.server_bind()
            self._http_server.server_activate()
        except OSError:
            self._http_server.server_close()
            self._http_server = None
            raise
        self._running = True
        _install_unraisable_hook()
        logger.info("[MCP] Server started at http://%s:%s/mcp", host, port)

        def serve_forever() -> None:
            try:
                self._http_server.serve_forever()
            except Exception:
                logger.exception("[MCP] Server error")
            finally:
                self._running = False

        if background:
            self._server_thread = threading.Thread(target=serve_forever, daemon=True)
            self._server_thread.start()
        else:
            serve_forever()

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        with self._http_streams_lock:
            streams = [s for group in self._http_streams.values() for s in group]
            self._http_streams.clear()
        for stream in streams:
            stream.close()
        if self._http_server is not None:
            try:
                self._http_server.shutdown()
                self._http_server.server_close()
            except Exception:
                pass
            self._http_server = None
        if self._server_thread is not None:
            self._server_thread.join(timeout=5)
            self._server_thread = None
        _uninstall_unraisable_hook()
        logger.info("[MCP] Server stopped")

    def stdio(self, stdin=None, stdout=None) -> None:
        stdin = stdin or sys.stdin.buffer
        stdout = stdout or sys.stdout.buffer
        while True:
            try:
                line = stdin.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                response = self.registry.dispatch(line)
                if response is not None:
                    stdout.write(json.dumps(response).encode("utf-8") + b"\n")
                    stdout.flush()
            except (BrokenPipeError, KeyboardInterrupt):
                break

    # ---- session helpers ----
    def register_http_session(self, session_id: str) -> None:
        now = time.monotonic()
        with self._http_sessions_lock:
            self._http_sessions.pop(session_id, None)
            self._http_sessions[session_id] = now
            self._prune_sessions(now)

    def has_http_session(self, session_id: str) -> bool:
        """Is ``session_id`` one of ours (and not expired)? Refreshes its TTL."""
        now = time.monotonic()
        with self._http_sessions_lock:
            self._prune_sessions(now)
            if session_id not in self._http_sessions:
                return False
            self._http_sessions.pop(session_id, None)
            self._http_sessions[session_id] = now
            return True

    def remove_http_session(self, session_id: str) -> bool:
        """Terminate ``session_id``; True when it existed."""
        now = time.monotonic()
        with self._http_sessions_lock:
            self._prune_sessions(now)
            existed = self._http_sessions.pop(session_id, None) is not None
        with self._http_streams_lock:
            streams = list(self._http_streams.pop(session_id, ()))
        for stream in streams:
            stream.close()
        return existed

    def register_http_stream(self, session_id: str, stream) -> None:
        with self._http_streams_lock:
            self._http_streams.setdefault(session_id, set()).add(stream)

    def unregister_http_stream(self, session_id: str, stream) -> None:
        with self._http_streams_lock:
            streams = self._http_streams.get(session_id)
            if streams is None:
                return
            streams.discard(stream)
            if not streams:
                self._http_streams.pop(session_id, None)

    def _notify_session(self, session_id: str, payload) -> None:
        """Enqueue a JSON-RPC notification for every GET /mcp stream of a session."""
        with self._http_streams_lock:
            streams = list(self._http_streams.get(session_id, ()))
        for stream in streams:
            stream.send_event(payload)

    def report_progress(self, progress, total=None, message=None) -> bool:
        """Send ``notifications/progress`` if the current call asked for it.

        No-op unless the client supplied ``params._meta.progressToken`` and a
        Streamable-HTTP session with an open GET /mcp stream.
        """
        token = getattr(_progress_ctx, "token", None)
        scope = get_current_scope()
        if token is None or not scope:
            return False
        params: dict = {"progressToken": token, "progress": progress}
        if total is not None:
            params["total"] = total
        if message:
            params["message"] = message
        self._notify_session(scope, {
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": params,
        })
        return True

    def _prune_sessions(self, now: float) -> None:
        if self.http_session_ttl_sec > 0:
            cutoff = now - self.http_session_ttl_sec
            expired = [s for s, t in self._http_sessions.items() if t < cutoff]
            for s in expired:
                self._http_sessions.pop(s, None)
        if self.http_session_max_count > 0:
            while len(self._http_sessions) > self.http_session_max_count:
                self._http_sessions.pop(next(iter(self._http_sessions)), None)

    def _note_query_token(self) -> None:
        """Warn once when a client uses the legacy ?token= spelling."""
        if self._query_token_warned:
            return
        self._query_token_warned = True
        logger.warning(
            "[MCP] ?token= query authentication is deprecated and accepted "
            "only on loopback binds; use the X-IDA-MCP-Token header instead")

    def _auth_ok(self) -> bool:
        """True if the current request may access the unsafe/extension surface.

        Returns True when auth is disabled (``auth_token is None``). Otherwise
        the per-request token (header, or loopback-only query) must match in
        constant time.
        """
        return self._token_matches(getattr(_request_auth, "token", None))

    def _token_matches(self, provided: str | None) -> bool:
        """Constant-time token check; True when auth is disabled."""
        expected = self.auth_token
        if not expected:
            return True
        if not provided:
            return False
        try:
            return secrets.compare_digest(str(provided), str(expected))
        except Exception:
            return False

    # ---- metrics (item 07) ----
    def _record_queue(self, waited_ms, reason):
        """Record admission-queue metrics without holding server locks."""
        self._metrics.record_queue(waited_ms, reason)

    def _record_call(self, name, *, errored=False, busy=False, duration_ms=None):
        """Record tool-call metrics without interrupting dispatch."""
        self._metrics.record_call(name, errored=errored, busy=busy,
                                  duration_ms=duration_ms)

    def get_stats(self, top: int = 25) -> dict:
        """Bounded, JSON-able per-tool metrics snapshot (for server_health)."""
        gate = self._tool_gate
        queue_depth = gate.waiting if gate is not None else 0
        return self._metrics.snapshot(top=top, queue_depth=queue_depth)

    # ---- audit (item 08) ----
    def _append_audit_line(self, path: str, line: str) -> None:
        """Append one JSONL line with 0600 permissions and size rotation.

        Rotation is opt-in via ``IDA_MCP_AUDIT_MAX_BYTES`` (default 10 MiB);
        ``IDA_MCP_AUDIT_MAX_FILES`` keeps that many rotated files. Exceptions
        are swallowed so audit I/O never breaks a tool response.
        """
        payload = line + "\n"
        try:
            with self._audit_lock:
                max_bytes = int(self.audit_max_bytes or 0)
                max_files = max(0, int(self.audit_max_files or 0))
                try:
                    size = os.path.getsize(path)
                except OSError:
                    size = 0
                if max_bytes > 0 and size and size + len(payload.encode("utf-8")) > max_bytes:
                    if max_files > 0:
                        for i in range(max_files - 1, 0, -1):
                            src = f"{path}.{i}"
                            dst = f"{path}.{i + 1}"
                            try:
                                if os.path.exists(src):
                                    os.replace(src, dst)
                            except OSError:
                                pass
                        try:
                            if os.path.exists(path):
                                os.replace(path, f"{path}.1")
                        except OSError:
                            pass
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
                fd = os.open(path, flags, 0o600)
                try:
                    try:
                        os.fchmod(fd, 0o600)
                    except (AttributeError, OSError):
                        pass
                    with os.fdopen(fd, "a", encoding="utf-8") as f:
                        f.write(payload)
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
        except Exception:
            pass

    def _write_audit(self, name, args, ok, error=None):
        """Append one JSONL record for a mutating call. Best-effort, opt-in."""
        path = self.audit_path
        if not path:
            return
        try:
            import datetime
            rec = {
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "tool": name,
                "ok": bool(ok),
                "unsafe": True,
                # "unsafe" is kept for log consumers written against it; the
                # level tells the two gated surfaces apart.
                "level": "dbg" if self._get_tool_extension(name) else "unsafe",
                "args": _sanitize_audit_args(args),
            }
            # The args preview is deliberately short, but for the script tools
            # the code IS the record: keep an integrity hash and the real
            # length so "what ran" can still be identified and verified.
            code = args.get("code") if isinstance(args, dict) else None
            if isinstance(code, str):
                rec["code_sha256"] = hashlib.sha256(
                    code.encode("utf-8", "replace")).hexdigest()
                rec["code_len"] = len(code)
            if error:
                rec["error"] = str(error)[:500]
            if self.audit_full and args:
                sidecar = self._write_audit_full(name, args)
                if sidecar:
                    rec["args_full"] = sidecar
            line = json.dumps(rec, separators=(",", ":"), default=str)
            self._append_audit_line(path, line)
        except Exception:
            pass

    def _write_audit_full(self, name, args) -> str | None:
        """Append the untruncated args to ``<audit_path>.args.jsonl``.

        Opt-in (``IDA_MCP_AUDIT_FULL``): the main audit file stays small and
        readable, while the sidecar keeps exactly what was sent -- including the
        full body of ``execute_script``. Returns the sidecar's file name so the
        main record can point at it, or None when the write failed.
        """
        path = self.audit_path
        if not path:
            return None
        sidecar = path + ".args.jsonl"
        try:
            import datetime
            rec = {
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "tool": name,
                "args": args,
            }
            line = json.dumps(rec, separators=(",", ":"), default=str)
            self._append_audit_line(sidecar, line)
            return os.path.basename(sidecar)
        except Exception:
            return None

    def _origin_allowed(self, origin: str) -> bool:
        if not origin:
            return False
        allowed = self.cors_allowed_origins
        if callable(allowed):
            return allowed(origin)
        if isinstance(allowed, str):
            allowed = [allowed]
        return "*" in allowed or origin in allowed

    def cors_localhost(self, origin: str) -> bool:
        """Allow this endpoint's own origin plus explicitly configured ones.

        Browsers send ``Origin`` on POSTs and the server echoes it in
        ``Access-Control-Allow-Origin``. Accepting *any* loopback origin let a
        page served from a different local port (another dev server, a local
        web app, or script injected into one) call the tokenless read surface
        and read the IDB contents back. Only the origin this server is bound
        to (loopback host spelling and port) is trusted implicitly; other
        local origins must be listed in ``cors_allow_origins`` by the operator
        (``IDA_MCP_CORS_ORIGINS``).
        """
        if not origin:
            return False
        if origin in self.cors_allow_origins:
            return True
        try:
            parsed = urlparse(origin)
            origin_port = parsed.port
        except ValueError:
            return False
        if parsed.scheme != "http" or not _is_loopback_host(parsed.hostname):
            return False
        address = getattr(self._http_server, "server_address", None)
        if not address:
            return False
        bound_host, bound_port = address[0], address[1]
        if not _is_loopback_host(str(bound_host)):
            return False
        return origin_port == bound_port

    # ---- MCP protocol methods ----
    def _mcp_ping(self, _meta=None):
        return {}

    def _mcp_initialize(self, protocolVersion=None, capabilities=None, clientInfo=None,
                        _meta=None):
        if protocolVersion not in SUPPORTED_PROTOCOL_VERSIONS:
            protocolVersion = PREFERRED_PROTOCOL_VERSION
        caps: dict = {"tools": {}}
        # Advertise resources/prompts only when some are registered, so a client
        # never sees an empty capability it can't use.
        if self.resources.methods:
            caps["resources"] = {"subscribe": False, "listChanged": False}
        if self.prompts.methods:
            caps["prompts"] = {}
        return {
            "protocolVersion": protocolVersion,
            "capabilities": caps,
            "serverInfo": {"name": self.name, "version": self.version},
            "instructions": (
                "IDA tools share one main thread. Issue one tools/call at a "
                "time and wait for its result; do not fan out parallel tool "
                "calls. Concurrent calls are queued and may return a retryable "
                "busy error when the queue is full."
            ),
        }

    def _mcp_tools_list(self, _meta=None):
        unknown = _unknown_profile()
        if unknown is not None:
            raise JsonRpcException(-32602, _unknown_profile_error(unknown))
        # Without a valid token the dangerous surface (unsafe + extension
        # tools) stays hidden, exactly as if ?unsafe=/?ext= were absent.
        auth_ok = self._auth_ok()
        unsafe_allowed = getattr(_unsafe_per_thread, "allowed", False) and auth_ok
        enabled = _enabled_extension_groups() if auth_ok else set()
        _profile_name, profile_set = _active_profile()
        tools = []
        for func_name, func in self.tools.methods.items():
            group = self._get_tool_extension(func_name)
            if group is not None and group not in enabled:
                continue
            if func_name in self.unsafe_tools and not unsafe_allowed:
                continue
            if profile_set is not None and func_name not in profile_set:
                continue
            tools.append(self._generate_tool_schema(func_name, func))
        return {"tools": tools}

    def _get_tool_extension(self, func_name: str):
        for group, tools in self._extensions_registry.items():
            if func_name in tools:
                return group
        return None

    def _introspect(self, func_name, func):
        """Return cached ``(type_hints, signature_parameters)`` for a tool."""
        cached = self._introspect_cache.get(func_name)
        if cached is not None:
            return cached
        try:
            hints = get_type_hints(func, include_extras=True)
        except Exception:
            hints = {}
        parameters: dict[str, inspect.Parameter] = {}
        try:
            parameters = dict(inspect.signature(func).parameters)
        except (TypeError, ValueError):
            pass
        self._introspect_cache[func_name] = (hints, parameters)
        return hints, parameters

    def _generate_tool_schema(self, func_name, func):
        cached = self._schema_cache.get(func_name)
        if cached is not None:
            return cached
        hints, parameters = self._introspect(func_name, func)
        props = {}
        required = []
        for pname, param in parameters.items():
            if pname in ("_meta",):
                continue
            annotation = hints.get(pname, param.annotation)
            inner, enum_values, desc = _unwrap_annotation(annotation)
            prop = {"type": _json_type_for(inner)}
            if desc:
                prop["description"] = desc
            if enum_values is not None:
                prop["enum"] = enum_values
            if (param.default is not inspect.Parameter.empty
                    and _json_safe_default(param.default)):
                prop["default"] = param.default
            props[pname] = prop
            if param.default is inspect.Parameter.empty:
                required.append(pname)
        schema = {
            "name": func_name,
            "description": (func.__doc__ or "").strip(),
            "inputSchema": {"type": "object", "properties": props},
            "annotations": self._tool_annotations(func_name),
        }
        if required:
            schema["inputSchema"]["required"] = required
        self._schema_cache[func_name] = schema
        return schema

    def _tool_annotations(self, func_name) -> dict:
        """MCP tool hints derived from the registry's own gating metadata.

        ``unsafe`` is exactly the mutating surface (debugger tools are both
        ``@unsafe`` and ``@ext``), so it drives every hint: reads are read-only
        and idempotent; writes are not read-only and may destroy data, the
        conservative default that makes clients ask for confirmation.
        """
        mutating = func_name in self.unsafe_tools
        return {
            "readOnlyHint": not mutating,
            "destructiveHint": mutating,
            "idempotentHint": not mutating,
            "openWorldHint": False,
        }

    def _apply_legacy_aliases(self, name, arguments):
        """Rename deprecated argument spellings to their canonical name.

        ``count`` -> ``limit`` and ``var_name`` -> ``name``, but only when the
        tool declares the canonical parameter and not the legacy one. A single
        pass over a copy keeps the caller's dict untouched.
        """
        if not isinstance(arguments, dict) or not arguments:
            return arguments
        func = self.tools.methods.get(name)
        if func is None:
            return arguments
        hints, parameters = self._introspect(name, func)
        renamed = None
        for old, new in _LEGACY_ARG_ALIASES.items():
            if old not in arguments or old in parameters or new not in parameters:
                continue
            if new in arguments:
                # Both spellings present: the canonical one wins.
                renamed = dict(arguments) if renamed is None else renamed
                renamed.pop(old, None)
                continue
            if renamed is None:
                renamed = dict(arguments)
            renamed[new] = renamed.pop(old)
        return renamed if renamed is not None else arguments

    def _coerce_tool_arguments(self, name: str, arguments):
        """Coerce stringified scalars in ``arguments`` to annotated types.

        Best-effort and per-argument: values whose annotation is not
        ``int``/``float``/``bool`` (or that cannot be parsed) are left alone,
        and any introspection failure returns ``arguments`` unchanged.
        """
        if not isinstance(arguments, dict) or not arguments:
            return arguments
        func = self.tools.methods.get(name)
        if func is None:
            return arguments
        hints, parameters = self._introspect(name, func)
        coerced = None
        for pname, value in arguments.items():
            if not isinstance(value, str):
                continue
            annotation = hints.get(pname)
            if annotation is None:
                param = parameters.get(pname)
                annotation = getattr(param, "annotation", None)
            if annotation is None:
                continue
            new_value = _coerce_scalar(value, annotation)
            if new_value is not value:
                if coerced is None:
                    coerced = dict(arguments)
                coerced[pname] = new_value
        return coerced if coerced is not None else arguments

    def _tool_access_error(self, name: str) -> str | None:
        """Why the current request may NOT use tool ``name`` (None = allowed).

        Single source of truth for the unsafe / extension / token / profile
        gates, shared by tools/call and tool-backed resources.
        """
        auth_ok = self._auth_ok()
        unknown = _unknown_profile()
        if unknown is not None:
            return _unknown_profile_error(unknown)
        token_hint = (f"Tool '{name}' requires a valid auth token. Pass it as the "
                      f"X-IDA-MCP-Token header (preferred; ?token= is "
                      f"loopback-only and deprecated); it is printed to IDA on startup.")
        unsafe_requested = getattr(_unsafe_per_thread, "allowed", False)
        if name in self.unsafe_tools and not (unsafe_requested and auth_ok):
            if unsafe_requested and not auth_ok:
                return token_hint
            return f"Tool '{name}' requires unsafe mode. Add ?unsafe=true to the endpoint URL."
        tool_group = self._get_tool_extension(name)
        enabled_groups = _enabled_extension_groups() if auth_ok else set()
        if tool_group is not None and tool_group not in enabled_groups:
            if tool_group in _enabled_extension_groups() and not auth_ok:
                return token_hint
            return (f"Tool '{name}' requires extension '{tool_group}'. "
                    f"Add ?ext={tool_group} to the endpoint URL.")
        profile_name, profile_set = _active_profile()
        if profile_set is not None and name not in profile_set:
            return (f"Tool '{name}' is not in profile '{profile_name}'. "
                    f"Reconnect with ?profile=readonly (or no profile) to unlock more tools.")
        return None

    def _is_audited(self, name: str) -> bool:
        return name in self.unsafe_tools or self._get_tool_extension(name) is not None

    def _mcp_tools_call(self, name, arguments=None, _meta=None):
        denied = self._tool_access_error(name)
        if denied is not None:
            return {
                "content": [{"type": "text", "text": denied}],
                "isError": True,
                "structuredContent": {
                    "error": "access_denied", "message": denied,
                    "tool": name, "retryable": False,
                },
            }
        # A list/scalar would reach the registry as positional arguments
        # (`func(*params)`), skipping the schema and the scalar coercion.
        if arguments is not None and not isinstance(arguments, dict):
            raise JsonRpcException(
                -32602, "'arguments' must be a JSON object, got "
                        f"{type(arguments).__name__}")
        request_id = get_current_request_id()
        if request_id is not None:
            register_pending_request(request_id)
        try:
            admitted, gate, waited_ms, reason, depth = self._admit_tool(
                get_current_cancel_event())
        except BaseException:
            if request_id is not None:
                try:
                    unregister_pending_request(request_id)
                except Exception:
                    pass
            raise
        if not admitted:
            logger.debug("[MCP] tools/call %s not admitted: %s (waited %.1fms)",
                         name, reason, waited_ms)
            if request_id is not None:
                try:
                    unregister_pending_request(request_id)
                except Exception:
                    pass
            self._record_call(name, busy=True)
            if reason == "cancelled":
                return {
                    "content": [{"type": "text", "text":
                                 "Request cancelled while waiting for the IDA main thread."}],
                    "isError": True,
                    "structuredContent": {"cancelled": True, "tool": name},
                }
            return {
                "content": [{"type": "text", "text": (
                    f"Server busy: the IDA main-thread queue is full or the wait "
                    f"timed out (tool '{name}', reason={reason}, "
                    f"waited {waited_ms:.0f}ms, queue depth {depth}). "
                    f"Retry shortly and issue one tool call at a time.")}],
                "isError": True,
                "structuredContent": {
                    "busy": True, "retryable": True, "tool": name,
                    "reason": reason, "queue_depth": depth,
                    "queue_wait_ms": round(waited_ms, 1),
                },
            }
        progress_token = _meta.get("progressToken") if isinstance(_meta, dict) else None
        previous_progress = getattr(_progress_ctx, "token", None)
        _progress_ctx.token = progress_token
        _t0 = time.perf_counter()
        # Pessimistic defaults: an unexpected exception escaping below is
        # still recorded (and audited) as a failure.
        _errored = True
        _error_text: str | None = "internal error"
        try:
            arguments = self._apply_legacy_aliases(name, arguments)
            arguments = self._coerce_tool_arguments(name, arguments)
            tool_response = self.tools.dispatch({
                "jsonrpc": "2.0",
                "method": name,
                "params": arguments,
                "id": None,
            })
            if tool_response and "error" in tool_response:
                error = tool_response["error"]
                _error_text = error.get("message", "Unknown error")
                return {
                    "content": [{"type": "text", "text": _error_text}],
                    "isError": True,
                    "structuredContent": {
                        "error": _error_text,
                        "code": error.get("code"),
                        "tool": name,
                    },
                }
            result = tool_response.get("result") if tool_response else None
            parsed = _parse_structured(result)
            # content.text is model-readable text. Tool bodies already encode
            # structured data to a JSON string, so emit a string result
            # verbatim and only serialize a non-string result (int/dict/...),
            # avoiding the double-encoding json.dumps(str) would produce.
            if isinstance(result, str):
                text = result
            else:
                text = json.dumps(result, separators=(",", ":"))
            cap = self.max_output_chars
            if cap and len(text) > cap:
                _error_text = f"output_too_large ({len(text)} > {cap} chars)"
                return {
                    "content": [{"type": "text", "text": (
                        f"Output too large: {len(text)} chars exceed the {cap}-char cap. "
                        f"Narrow the request (use the tool's limit/offset or a tighter "
                        f"filter), or raise IDA_MCP_MAX_OUTPUT.")}],
                    "structuredContent": {"error": "output_too_large",
                                          "size": len(text), "cap": cap, "tool": name},
                    "isError": True,
                }
            structured = parsed if isinstance(parsed, dict) else {"result": parsed}
            _errored = _is_tool_error(parsed)
            _error_text = parsed["error"] if _errored else None
            return {
                "content": [{"type": "text", "text": text}],
                "structuredContent": structured,
                "isError": _errored,
            }
        finally:
            _progress_ctx.token = previous_progress
            if request_id is not None:
                try:
                    unregister_pending_request(request_id)
                except Exception:
                    # An unhashable id can fail here too; never let it skip
                    # the gate release below.
                    pass
            if gate is not None:
                try:
                    gate.release()
                except Exception:
                    pass
            # Metrics + optional audit for every executed call (gate on or
            # off), after releasing the gate so file I/O never extends the
            # main-thread hold.
            self._record_call(name, errored=_errored,
                              duration_ms=(time.perf_counter() - _t0) * 1000.0)
            if self.audit_path and self._is_audited(name):
                self._write_audit(name, arguments, ok=not _errored,
                                  error=_error_text if _errored else None)

    def _mcp_notifications_initialized(self):
        return None

    def _mcp_notifications_cancelled(self, requestId=None, _meta=None):
        if requestId is not None:
            cancel_request(requestId)
        return None

    def _resource_access_error(self, func) -> str | None:
        backing = getattr(func, "__resource_tool__", None)
        return self._tool_access_error(backing) if backing else None

    def _mcp_resources_list(self, _meta=None):
        resources = []
        for func in self.resources.methods.values():
            uri = getattr(func, "__resource_uri__", None)
            if not uri:
                continue
            if self._resource_access_error(func) is not None:
                continue
            resources.append({
                "uri": uri,
                "name": getattr(func, "__resource_name__", func.__name__),
                "description": (func.__doc__ or "").strip(),
                "mimeType": getattr(func, "__resource_mime__", "application/json"),
            })
        return {"resources": resources}

    def _mcp_resource_templates_list(self, _meta=None):
        templates = []
        for tmpl in self._resource_templates:
            backing = tmpl.get("tool")
            if backing and self._tool_access_error(backing) is not None:
                continue
            templates.append({
                "uriTemplate": tmpl["uriTemplate"],
                "name": tmpl["name"],
                "description": tmpl["description"],
                "mimeType": tmpl["mimeType"],
            })
        return {"resourceTemplates": templates}

    def _mcp_resources_read(self, uri, _meta=None):
        target = None
        query: dict[str, list[str]] = {}
        for func in self.resources.methods.values():
            if getattr(func, "__resource_uri__", None) == uri:
                target = func
                break
        if target is None:
            # Queryable resource: ida://functions?limit=10, ida://strings?... .
            # The static reader supplies defaults and receives only the
            # keyword arguments it declares, so unknown query keys are ignored.
            base, _, raw_query = uri.partition("?")
            for func in self.resources.methods.values():
                if getattr(func, "__resource_uri__", None) == base:
                    target = func
                    query = parse_qs(raw_query, keep_blank_values=True)
                    break
        if target is None:
            raise JsonRpcException(-32602, f"Unknown resource: {uri}")
        denied = self._resource_access_error(target)
        if denied is not None:
            raise JsonRpcException(-32002, f"Resource {uri} unavailable: {denied}")
        # Same admission as tools/call: readers run IDA work on the main
        # thread, so they must not overlap a running tool (UI freeze, and a
        # pumped wait box could re-enter @idasync mid-tool).
        stat_name = f"resource:{uri}"
        admitted, gate = self._try_enter_gate()
        if not admitted:
            self._record_call(stat_name, busy=True)
            raise JsonRpcException(
                -32000, f"Server busy: another tool is running on the IDA main thread. "
                        f"Retry reading {uri} shortly.", {"busy": True})
        t0 = time.perf_counter()
        errored = True
        try:
            kwargs: dict[str, str] = {}
            if query:
                params = inspect.signature(target).parameters
                kwargs = {k: v[0] for k, v in query.items()
                          if k in params and v}
            result = target(**kwargs)
            errored = False
        finally:
            if gate is not None:
                try:
                    gate.release()
                except Exception:
                    pass
            self._record_call(stat_name, errored=errored,
                              duration_ms=(time.perf_counter() - t0) * 1000.0)
        text = result if isinstance(result, str) else json.dumps(result, default=str)
        cap = self.max_output_chars
        if cap and len(text) > cap:
            raise JsonRpcException(
                -32000, f"Output too large: resource {uri} is {len(text)} chars, over the "
                        f"{cap}-char cap. Use the backing tool with limit/offset, or raise "
                        f"IDA_MCP_MAX_OUTPUT.",
                {"error": "output_too_large", "size": len(text), "cap": cap})
        mime = getattr(target, "__resource_mime__", None)
        if mime is None:
            mime = "application/json"
            try:
                if not isinstance(json.loads(text), (dict, list)):
                    mime = "text/plain"
            except Exception:
                mime = "text/plain"
        return {"contents": [{"uri": uri, "mimeType": mime, "text": text}]}

    def _mcp_prompts_list(self, _meta=None):
        prompts = []
        for name, func in self.prompts.methods.items():
            args = []
            try:
                for p in inspect.signature(func).parameters.values():
                    if p.name.startswith("_"):
                        continue
                    args.append({"name": p.name,
                                 "required": p.default is inspect.Parameter.empty})
            except (TypeError, ValueError):
                pass
            prompts.append({"name": name,
                            "description": (func.__doc__ or "").strip(),
                            "arguments": args})
        return {"prompts": prompts}

    def _mcp_prompts_get(self, name, arguments=None, _meta=None):
        func = self.prompts.methods.get(name)
        if func is None:
            raise JsonRpcException(-32602, f"Unknown prompt: {name}")
        result = func(**(arguments or {}))
        if isinstance(result, dict) and "messages" in result:
            return result
        if isinstance(result, str):
            messages = [{"role": "user",
                         "content": {"type": "text", "text": result}}]
        elif isinstance(result, list):
            messages = result
        else:
            messages = [{"role": "user",
                         "content": {"type": "text",
                                     "text": json.dumps(result, default=str)}}]
        return {"description": (func.__doc__ or "").strip(), "messages": messages}

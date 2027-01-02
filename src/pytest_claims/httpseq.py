"""Stdlib-only HTTP adapters (WSGI, ASGI, and urllib) composing on `SequenceRecorder.call()`."""

from __future__ import annotations

import base64
import urllib.error
import urllib.request
from collections.abc import Awaitable, Callable, Coroutine, Iterable, Iterator, Mapping
from typing import Any
from urllib.parse import urlsplit

from pytest_claims._views.views import CallDone, SequenceRecorder

type RequestLabelFn = Callable[[str, str, Mapping[str, str]], str]
type ResponseLabelFn = Callable[[int, Mapping[str, str]], str]

_HTTP_STATUS_ERROR = RuntimeError("http error status")


def _redact_auth_header(seq: SequenceRecorder, raw: str) -> None:
    trimmed = raw.strip()
    if not trimmed:
        return
    seq.redact(trimmed)
    if " " not in trimmed:
        return
    scheme, creds = trimmed.split(" ", 1)
    creds = creds.strip()
    if not creds:
        return
    seq.redact(creds)
    if scheme.lower() == "basic":
        try:
            decoded = base64.b64decode(creds).decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001 # ignore malformed base64 in tests
            decoded = ""
        if decoded:
            seq.redact(decoded)
            if ":" in decoded:
                user, pw = decoded.split(":", 1)
                if user:
                    seq.redact(user)
                if pw:
                    seq.redact(pw)


def _redact_cookie_value(seq: SequenceRecorder, val: str) -> None:
    cleaned = val.strip()
    if not cleaned:
        return
    seq.redact(cleaned)
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        inner = cleaned[1:-1]
        if inner:
            seq.redact(inner)


def _redact_cookie_header(seq: SequenceRecorder, raw: str, *, set_cookie: bool) -> None:
    seq.redact(raw)
    parts = [raw.split(";", 1)[0]] if set_cookie else raw.split(";")
    for part in parts:
        if "=" in part:
            _, cval = part.strip().split("=", 1)
            _redact_cookie_value(seq, cval)


def _redact_headers(seq: SequenceRecorder, headers: Iterable[tuple[str, str]]) -> None:
    for raw_k, raw_v in headers:
        k = raw_k.strip()
        v = raw_v.strip()
        if not k:
            continue
        lower_k = k.lower()
        if lower_k in ("authorization", "proxy-authorization"):
            _redact_auth_header(seq, v)
        elif lower_k == "cookie":
            _redact_cookie_header(seq, v, set_cookie=False)
        elif lower_k == "set-cookie":
            _redact_cookie_header(seq, v, set_cookie=True)
        elif lower_k in ("location", "referer"):
            seq.harvest(v)
        seq.harvest({k: v})


def _format_req_label(
    method: str,
    path: str,
    headers: Mapping[str, str],
    label_request: RequestLabelFn | None,
) -> str:
    clean_method = method.strip().upper() or "GET"
    clean_path = path.strip() or "/"
    if label_request is not None:
        custom = label_request(clean_method, clean_path, headers).strip()
        if custom:
            return custom
    return f"{clean_method} {clean_path}"


def _format_resp_label(
    status: int,
    headers: Mapping[str, str],
    label_response: ResponseLabelFn | None,
) -> str:
    code = status or 200
    if label_response is not None:
        custom = label_response(code, headers).strip()
        if custom:
            return custom
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v.split(";", 1)[0].strip()
            break
    return f"{code} {content_type}" if content_type else str(code)


def _wsgi_headers_from_environ(environ: Mapping[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in environ.items():
        if not isinstance(v, str):
            continue
        if k.startswith("HTTP_"):
            out[k[5:].replace("_", "-").title()] = v
        elif k in ("CONTENT_TYPE", "CONTENT_LENGTH") and v:
            out[k.replace("_", "-").title()] = v
    return out


class _WSGIGeneratorWrapper:
    """Delays WSGI `done()` until `start_response` fires during iteration (PEP 3333 generators)."""

    def __init__(
        self,
        body: Iterable[bytes],
        finish: Callable[[BaseException | None], None],
    ) -> None:
        self._body = body
        self._finish = finish

    def __iter__(self) -> Iterator[bytes]:
        try:
            for chunk in self._body:
                self._finish(None)
                yield chunk
        except BaseException as exc:
            self._finish(exc)
            raise
        else:
            self._finish(None)

    def close(self) -> None:
        """Delegate PEP 3333 `.close()` and ensure the sequence call is finalized."""
        try:
            close_fn = getattr(self._body, "close", None)
            if callable(close_fn):
                close_fn()
        finally:
            self._finish(None)


def wrap_wsgi(  # noqa: PLR0913 # public adapter options
    seq: SequenceRecorder,
    client: str,
    server: str,
    app: Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]],
    *,
    label_request: RequestLabelFn | None = None,
    label_response: ResponseLabelFn | None = None,
) -> Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]:
    """Wrap a PEP 3333 WSGI app so real HTTP requests and responses record into `seq`."""
    if not client.strip() or not server.strip():
        raise ValueError("wrap_wsgi: client and server participant names are required")

    def _wrapped(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET"))
        path = str(environ.get("PATH_INFO", "/")) or "/"
        qs = str(environ.get("QUERY_STRING", ""))
        if qs:
            seq.harvest(f"http://localhost{path}?{qs}")
        req_headers = _wsgi_headers_from_environ(environ)
        _redact_headers(seq, req_headers.items())
        done: CallDone = seq.call(client, server, _format_req_label(method, path, req_headers, label_request))

        started = False
        status_code = 200
        resp_headers: dict[str, str] = {}

        def _capture_start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
            nonlocal started, status_code
            started = True
            try:
                status_code = int(status.split(" ", 1)[0])
            except ValueError:
                status_code = 200
            _redact_headers(seq, headers)
            resp_headers.update({k: v for k, v in headers})
            return start_response(status, headers, exc_info)

        def _finish(exc: BaseException | None) -> None:
            if exc is not None:
                done("exception", exc)
                return
            err: BaseException | None = _HTTP_STATUS_ERROR if status_code >= 400 else None
            done(_format_resp_label(status_code, resp_headers, label_response), err)

        try:
            result = app(environ, _capture_start_response)
        except BaseException as exc:
            _finish(exc)
            raise
        if started:
            _finish(None)
            return result
        return _WSGIGeneratorWrapper(result, _finish)

    return _wrapped


def wrap_asgi[ScopeT: Mapping[str, Any], MsgT: Mapping[str, Any]](  # noqa: PLR0913 # public adapter options
    seq: SequenceRecorder,
    client: str,
    server: str,
    app: Callable[
        [ScopeT, Callable[[], Awaitable[MsgT]], Callable[[MsgT], Awaitable[None]]],
        Awaitable[None],
    ],
    *,
    label_request: RequestLabelFn | None = None,
    label_response: ResponseLabelFn | None = None,
) -> Callable[
    [ScopeT, Callable[[], Awaitable[MsgT]], Callable[[MsgT], Awaitable[None]]],
    Coroutine[Any, Any, None],
]:
    """Wrap an ASGI 3.0 HTTP app so real requests and responses record into `seq`."""
    if not client.strip() or not server.strip():
        raise ValueError("wrap_asgi: client and server participant names are required")

    async def _wrapped(
        scope: ScopeT,
        receive: Callable[[], Awaitable[MsgT]],
        send: Callable[[MsgT], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await app(scope, receive, send)
            return
        method = str(scope.get("method", "GET"))
        path = str(scope.get("path", "/")) or "/"
        raw_qs = scope.get("query_string", b"")
        if isinstance(raw_qs, bytes) and raw_qs:
            seq.harvest(f"http://localhost{path}?{raw_qs.decode('latin-1')}")
        raw_headers = scope.get("headers", ())
        req_header_pairs = [
            (k.decode("latin-1"), v.decode("latin-1"))
            for k, v in raw_headers
            if isinstance(k, bytes) and isinstance(v, bytes)
        ]
        _redact_headers(seq, req_header_pairs)
        req_headers = dict(req_header_pairs)
        done: CallDone = seq.call(client, server, _format_req_label(method, path, req_headers, label_request))

        status_code = 200
        resp_headers: dict[str, str] = {}

        async def _capture_send(message: MsgT) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                raw_status = message.get("status", 200)
                status_code = int(raw_status) if isinstance(raw_status, int) else 200
                r_hdrs = [
                    (k.decode("latin-1"), v.decode("latin-1"))
                    for k, v in message.get("headers", ())
                    if isinstance(k, bytes) and isinstance(v, bytes)
                ]
                _redact_headers(seq, r_hdrs)
                resp_headers.update(dict(r_hdrs))
            await send(message)

        try:
            await app(scope, receive, _capture_send)
        except BaseException as exc:
            done("exception", exc)
            raise
        err: BaseException | None = _HTTP_STATUS_ERROR if status_code >= 400 else None
        done(_format_resp_label(status_code, resp_headers, label_response), err)

    return _wrapped


class SequenceUrllibClient:
    """Thin stdlib `urllib.request` client wrapper recording HTTP round-trips into `seq`."""

    def __init__(  # noqa: PLR0913 # public adapter options
        self,
        seq: SequenceRecorder,
        client: str,
        server: str,
        *,
        opener: urllib.request.OpenerDirector | None = None,
        label_request: RequestLabelFn | None = None,
        label_response: ResponseLabelFn | None = None,
    ) -> None:
        if not client.strip() or not server.strip():
            raise ValueError("wrap_urllib: client and server participant names are required")
        self._seq = seq
        self._client = client
        self._server = server
        self._opener = opener or urllib.request.build_opener()
        self._label_request = label_request
        self._label_response = label_response

    def open(
        self, fullurl: str | urllib.request.Request, data: bytes | None = None, timeout: float | None = None
    ) -> Any:
        """Execute an HTTP request via `urllib.request` and record the call/return in `seq`."""
        raw_url = fullurl.full_url if isinstance(fullurl, urllib.request.Request) else fullurl
        if not raw_url.lower().startswith(("http://", "https://")):
            raise ValueError(f"wrap_urllib: only http:// and https:// URLs are permitted, got {raw_url!r}")
        req = (
            fullurl if isinstance(fullurl, urllib.request.Request) else urllib.request.Request(fullurl, data=data)  # noqa: S310 # http/https scheme allowlisted above
        )
        self._seq.harvest(req.full_url)
        req_header_pairs = list(req.header_items())
        _redact_headers(self._seq, req_header_pairs)
        req_headers = dict(req_header_pairs)
        method = req.get_method()
        path = urlsplit(req.full_url).path or "/"
        done = self._seq.call(
            self._client,
            self._server,
            _format_req_label(method, path, req_headers, self._label_request),
        )
        try:
            resp = self._opener.open(req, timeout=timeout) if timeout is not None else self._opener.open(req)
        except urllib.error.HTTPError as exc:
            if isinstance(exc_url := getattr(exc, "url", None), str) and exc_url:
                self._seq.harvest(exc_url)
            resp_header_pairs = list(exc.headers.items()) if exc.headers is not None else []
            _redact_headers(self._seq, resp_header_pairs)
            resp_headers = dict(resp_header_pairs)
            done(_format_resp_label(exc.code, resp_headers, self._label_response), exc)
            raise
        except BaseException as exc:
            done("transport error", exc)
            raise
        geturl = getattr(resp, "geturl", None)
        if callable(geturl) and isinstance(final_url := geturl(), str) and final_url:
            self._seq.harvest(final_url)
        resp_header_pairs = list(resp.headers.items()) if getattr(resp, "headers", None) is not None else []
        _redact_headers(self._seq, resp_header_pairs)
        resp_headers = dict(resp_header_pairs)
        status = int(getattr(resp, "status", 200) or 200)
        err: BaseException | None = _HTTP_STATUS_ERROR if status >= 400 else None
        done(_format_resp_label(status, resp_headers, self._label_response), err)
        return resp


def wrap_urllib(  # noqa: PLR0913 # public adapter options
    seq: SequenceRecorder,
    client: str,
    server: str,
    *,
    opener: urllib.request.OpenerDirector | None = None,
    label_request: RequestLabelFn | None = None,
    label_response: ResponseLabelFn | None = None,
) -> SequenceUrllibClient:
    """Return a stdlib `urllib.request` client wrapper recording real HTTP calls into `seq`."""
    return SequenceUrllibClient(
        seq,
        client,
        server,
        opener=opener,
        label_request=label_request,
        label_response=label_response,
    )


__all__ = [
    "RequestLabelFn",
    "ResponseLabelFn",
    "SequenceUrllibClient",
    "wrap_asgi",
    "wrap_urllib",
    "wrap_wsgi",
]

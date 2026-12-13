"""Minimal client for a **local** Ollama server.

Hard safety rail (matches CortexDF's whole data-locality ethic -- the same
reason evidence is never uploaded anywhere): the endpoint MUST resolve to a
loopback address. A non-local endpoint is refused at construction time unless
the operator sets the deliberate, clearly-named override
``CORTEXDF_ALLOW_REMOTE_OLLAMA=1``. There is no cloud/hosted fallback.

Stdlib only -- no new dependency. The Ollama HTTP API is simple JSON;
``/api/generate`` with ``stream=true`` returns newline-delimited JSON so a long
generation can report progress token-by-token.

A generation is bounded three ways, because it runs for tens of seconds on a
CPU-only laptop and must never outlive the investigator's patience or the app:

* a **total deadline** (``generate_deadline``), not just a per-read socket
  timeout -- a stream that keeps trickling tokens would otherwise never time out;
* a **size cap** on the assembled response (:data:`MAX_RESPONSE_CHARS`);
* a :class:`CancelToken`: cancelling shuts the socket down, which unblocks a
  read that is waiting on the model (prompt evaluation can take 20 s before the
  first token) and makes Ollama abandon the generation.
"""

from __future__ import annotations

import _socket
import http.client
import ipaddress
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, List, Optional
from urllib.parse import urlparse

__all__ = [
    "OLLAMA_DEFAULT_ENDPOINT",
    "REMOTE_OVERRIDE_ENV",
    "ENDPOINT_ENV",
    "OllamaClient",
    "GenerateResult",
    "OllamaError",
    "OllamaUnavailableError",
    "GenerationCancelled",
    "NonLocalEndpointError",
    "CancelToken",
    "MAX_RESPONSE_CHARS",
    "endpoint_is_local",
]

OLLAMA_DEFAULT_ENDPOINT = "http://localhost:11434"
ENDPOINT_ENV = "CORTEXDF_OLLAMA_ENDPOINT"
REMOTE_OVERRIDE_ENV = "CORTEXDF_ALLOW_REMOTE_OLLAMA"

# the assembled response is cut here even if the model keeps going; with
# num_predict bounding tokens this is a backstop against a runaway stream
MAX_RESPONSE_CHARS = 20_000
_MAX_LINE = 1 << 20                  # one NDJSON chunk; a real one is < 1 KiB

# host strings that are always loopback without a DNS lookup
_LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}


class OllamaError(RuntimeError):
    """Base class for Ollama client failures."""


class OllamaUnavailableError(OllamaError):
    """The local Ollama server could not be reached (not installed / not running)."""


class GenerationCancelled(OllamaError):
    """The generation was cancelled by the investigator (or by app exit)."""


class CancelToken:
    """Thread-safe cancellation for one generation.

    :meth:`cancel` may be called from any thread (the UI thread's Cancel button,
    or app shutdown). Hooks registered by the client run immediately -- the
    client registers one that shuts the HTTP socket down, so a read blocked on
    the model returns at once instead of when the next token arrives.
    """

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._hooks: list = []

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def cancel(self) -> None:
        self._event.set()
        with self._lock:
            hooks = list(self._hooks)
        for hook in hooks:
            try:
                hook()
            except Exception:       # pragma: no cover - a hook must never raise out
                pass

    def add_hook(self, hook: Callable[[], None]) -> Callable[[], None]:
        """Run ``hook`` on cancel (at once if already cancelled). Returns a
        function that unregisters it."""
        with self._lock:
            self._hooks.append(hook)
        if self.cancelled:
            hook()

        def remove() -> None:
            with self._lock:
                if hook in self._hooks:
                    self._hooks.remove(hook)
        return remove


class NonLocalEndpointError(OllamaError):
    """The configured endpoint is not a loopback address and the remote
    override is not set. Refused by design -- case data must not leave this
    machine."""


def _host_is_loopback(host: str) -> bool:
    """True iff ``host`` is unambiguously a loopback address.

    A bare hostname other than the well-known local names is resolved; if it
    resolves to anything non-loopback (or does not resolve) it is treated as
    non-local.
    """
    if not host:
        return False
    h = host.strip().strip("[]").lower()
    if h in _LOCAL_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None)
    except socket.gaierror:
        return False
    if not infos:
        return False
    for *_x, sockaddr in infos:
        try:
            if not ipaddress.ip_address(sockaddr[0]).is_loopback:
                return False
        except ValueError:
            return False
    return True


def endpoint_is_local(endpoint: str) -> bool:
    """True iff ``endpoint``'s host is a loopback address."""
    try:
        parsed = urlparse(endpoint)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    return _host_is_loopback(parsed.hostname or "")


def _remote_override_enabled(explicit: Optional[bool]) -> bool:
    if explicit is not None:
        return bool(explicit)
    return os.environ.get(REMOTE_OVERRIDE_ENV, "").strip().lower() in ("1", "true", "yes")


@dataclass
class GenerateResult:
    text: str
    model: str
    created_at: Optional[str] = None
    eval_count: int = 0
    eval_duration_ns: int = 0
    prompt_eval_count: int = 0
    total_duration_ns: int = 0
    done_reason: Optional[str] = None

    @property
    def tokens_per_second(self) -> Optional[float]:
        if self.eval_count and self.eval_duration_ns:
            return self.eval_count / (self.eval_duration_ns / 1e9)
        return None


class OllamaClient:
    """A thin, local-only wrapper over the Ollama HTTP API."""

    def __init__(
        self,
        endpoint: Optional[str] = None,
        *,
        connect_timeout: float = 3.0,
        generate_timeout: float = 120.0,
        generate_deadline: float = 600.0,
        allow_remote: Optional[bool] = None,
    ) -> None:
        self.endpoint = (endpoint or os.environ.get(ENDPOINT_ENV)
                         or OLLAMA_DEFAULT_ENDPOINT).rstrip("/")
        self.connect_timeout = connect_timeout
        # longest wait for any single read (model load + prompt evaluation
        # happen before the first byte), and the bound on the whole generation
        self.generate_timeout = generate_timeout
        self.generate_deadline = generate_deadline
        self._allow_remote = _remote_override_enabled(allow_remote)

        if not endpoint_is_local(self.endpoint) and not self._allow_remote:
            raise NonLocalEndpointError(
                f"refusing to use a non-local Ollama endpoint ({self.endpoint!r}). "
                f"CortexDF only talks to a loopback address so case data never "
                f"leaves this machine. Set {REMOTE_OVERRIDE_ENV}=1 to override "
                f"deliberately (not recommended)."
            )

    # -- health / discovery ------------------------------------------
    def _can_connect(self) -> bool:
        """Fast TCP pre-check. A refused connection to a loopback port returns
        in ~1 ms; without this, ``urllib`` on Windows spends seconds retrying
        (``localhost`` resolves to both 127.0.0.1 and ::1)."""
        parsed = urlparse(self.endpoint)
        host = (parsed.hostname or "127.0.0.1")
        port = parsed.port or (443 if parsed.scheme == "https" else 11434)
        candidates = []
        h = host.strip("[]").lower()
        if h in _LOCAL_HOSTNAMES:
            candidates = ["127.0.0.1", "::1"]
        else:
            candidates = [h]
        for addr in candidates:
            try:
                with socket.create_connection((addr, port), timeout=0.35):
                    return True
            except OSError:
                continue
        return False

    def is_available(self) -> bool:
        """True iff the local server answers ``/api/version``. Never raises."""
        if not self._can_connect():
            return False
        try:
            self._get("/api/version", timeout=self.connect_timeout)
            return True
        except OllamaError:
            return False

    def version(self) -> Optional[str]:
        try:
            data = self._get("/api/version", timeout=self.connect_timeout)
            return data.get("version")
        except OllamaError:
            return None

    def list_models(self) -> List[dict]:
        """Models already pulled locally. ``[]`` if the server is unreachable."""
        if not self._can_connect():
            return []
        try:
            data = self._get("/api/tags", timeout=self.connect_timeout)
        except OllamaError:
            return []
        return list(data.get("models") or [])

    def model_names(self) -> List[str]:
        return [m.get("name", "") for m in self.list_models() if m.get("name")]

    # -- generation ------------------------------------------------
    def generate(
        self,
        *,
        model: str,
        prompt: str,
        system: Optional[str] = None,
        options: Optional[dict] = None,
        on_token: Optional[Callable[[str], None]] = None,
        cancel: Optional[CancelToken] = None,
    ) -> GenerateResult:
        """Run one non-interactive completion. Streams so ``on_token`` can drive
        a progress indicator; returns the assembled text + timing metadata.

        Raises :class:`GenerationCancelled` if ``cancel`` fires, and
        :class:`OllamaError` if the whole generation exceeds
        ``generate_deadline`` seconds."""
        body = {
            "model": model,
            "prompt": prompt,
            "stream": True,
            "options": options or {},
        }
        if system:
            body["system"] = system

        parsed = urlparse(self.endpoint)
        https = parsed.scheme == "https"
        conn_cls = http.client.HTTPSConnection if https else http.client.HTTPConnection
        conn = conn_cls(parsed.hostname or "127.0.0.1",
                        parsed.port or (443 if https else 11434),
                        timeout=self.generate_timeout)
        path = (parsed.path or "").rstrip("/") + "/api/generate"
        deadline = time.monotonic() + self.generate_deadline

        # our own reference: http.client drops ``conn.sock`` as soon as the
        # response says the connection will close, while the response keeps
        # reading from that same socket
        held: list = []

        def _abort() -> None:
            # shutdown() alone does not wake a timed read on Windows (it waits
            # in select()); closing the OS handle does. socket.close() would
            # defer that while the response's makefile() still references the
            # socket, so the handle is closed at the C level.
            for sock in held:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    _socket.socket.close(sock)
                except OSError:
                    pass

        remove_hook = cancel.add_hook(_abort) if cancel is not None else None
        parts: List[str] = []
        size = 0
        meta: dict = {}
        capped = False
        try:
            if cancel is not None and cancel.cancelled:
                raise GenerationCancelled("AI generation cancelled")
            conn.connect()
            held.append(conn.sock)
            if cancel is not None and cancel.cancelled:
                raise GenerationCancelled("AI generation cancelled")
            conn.request("POST", path, body=json.dumps(body).encode("utf-8"),
                         headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            if resp.status != 200:
                detail = resp.read(4096).decode("utf-8", "replace").strip()
                raise OllamaError(f"Ollama answered HTTP {resp.status}: {detail[:300]}")
            while True:
                if cancel is not None and cancel.cancelled:
                    raise GenerationCancelled("AI generation cancelled")
                if time.monotonic() > deadline:
                    raise OllamaError(
                        f"Ollama generation exceeded the {self.generate_deadline:.0f}s limit")
                raw_line = resp.readline(_MAX_LINE)
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", "replace").strip()
                if not line:
                    continue
                try:
                    chunk = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if chunk.get("error"):
                    raise OllamaError(f"Ollama error: {chunk['error']}")
                piece = chunk.get("response", "")
                if piece:
                    room = MAX_RESPONSE_CHARS - size
                    if len(piece) >= room:
                        piece, capped = piece[:room], True
                    parts.append(piece)
                    size += len(piece)
                    if on_token is not None:
                        on_token(piece)
                    if capped:
                        break            # closing the connection stops the model
                if chunk.get("done"):
                    meta = chunk
                    break
        except GenerationCancelled:
            raise
        except (TimeoutError, socket.timeout) as exc:
            if cancel is not None and cancel.cancelled:
                raise GenerationCancelled("AI generation cancelled") from exc
            raise OllamaError(f"Ollama did not answer within "
                              f"{self.generate_timeout:.0f}s") from exc
        except (OSError, http.client.HTTPException) as exc:
            if cancel is not None and cancel.cancelled:
                raise GenerationCancelled("AI generation cancelled") from exc
            raise OllamaUnavailableError(
                f"could not reach Ollama at {self.endpoint}: {exc}") from exc
        finally:
            if remove_hook is not None:
                remove_hook()
            conn.close()

        if cancel is not None and cancel.cancelled:
            raise GenerationCancelled("AI generation cancelled")
        if not meta and not capped:
            raise OllamaError("the connection to Ollama closed before the model finished")

        return GenerateResult(
            text="".join(parts).strip(),
            model=model,
            created_at=meta.get("created_at"),
            eval_count=int(meta.get("eval_count") or 0),
            eval_duration_ns=int(meta.get("eval_duration") or 0),
            prompt_eval_count=int(meta.get("prompt_eval_count") or 0),
            total_duration_ns=int(meta.get("total_duration") or 0),
            done_reason=meta.get("done_reason") or ("length" if capped else None),
        )

    # -- internals ------------------------------------------------
    def _get(self, path: str, *, timeout: float) -> dict:
        try:
            req = urllib.request.Request(f"{self.endpoint}{path}", method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise OllamaUnavailableError(
                f"could not reach Ollama at {self.endpoint}{path}: {exc}") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise OllamaUnavailableError(
                f"Ollama did not respond within {timeout:.0f}s") from exc
        except (json.JSONDecodeError, ValueError) as exc:
            raise OllamaError(f"unexpected response from Ollama: {exc}") from exc

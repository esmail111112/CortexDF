"""The AI narration is bounded: cancellable, deadline-limited, size-capped, and
its prompt always fits the model's context.

These run the real :class:`OllamaClient` against a tiny local HTTP server that
behaves like ``/api/generate`` (streamed NDJSON), so cancellation and timeouts
are exercised on real sockets.
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from app.core.ai_explanation import (
    MAX_PROMPT_CHARS,
    NUM_CTX,
    OMITTED_KEY,
    SCOPE_ATTACK_CHAIN,
    AiExplanationService,
    fit_payload,
    render_prompt,
)
from app.core.ollama_client import (
    MAX_RESPONSE_CHARS,
    CancelToken,
    GenerationCancelled,
    OllamaClient,
    OllamaError,
)


class _Ollama(BaseHTTPRequestHandler):
    """Behaviour is chosen per server via ``server.mode``."""

    def log_message(self, *a):          # keep pytest output clean
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.server.bodies.append(json.loads(self.rfile.read(length)))
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.end_headers()
        mode = self.server.mode
        try:
            if mode == "ok":
                for w in ("One ", "grounded ", "sentence."):
                    self._chunk({"response": w, "done": False})
                self._chunk({"response": "", "done": True, "eval_count": 3,
                             "eval_duration": 3_000_000, "done_reason": "stop"})
            elif mode == "silent":            # "prompt evaluation" that never ends
                self.server.release.wait(30)
            elif mode == "trickle":           # tokens forever, never done
                while not self.server.release.is_set():
                    self._chunk({"response": "tok ", "done": False})
                    time.sleep(0.05)
            elif mode == "flood":             # huge pieces
                for _ in range(100):
                    self._chunk({"response": "x" * 5000, "done": False})
                self._chunk({"response": "", "done": True})
        except (ConnectionError, OSError):
            pass                              # the client hung up -- expected

    def _chunk(self, obj):
        self.wfile.write((json.dumps(obj) + "\n").encode())
        self.wfile.flush()


@pytest.fixture()
def ollama():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Ollama)
    srv.daemon_threads = True
    srv.mode, srv.bodies, srv.release = "ok", [], threading.Event()
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.release.set()
    srv.shutdown()
    srv.server_close()


def _client(srv, **kw):
    return OllamaClient(f"http://127.0.0.1:{srv.server_address[1]}", **kw)


def test_normal_generation_streams_and_returns_metadata(ollama):
    toks = []
    r = _client(ollama).generate(model="m", prompt="p", on_token=toks.append)
    assert r.text == "One grounded sentence." and toks == ["One ", "grounded ", "sentence."]
    assert r.eval_count == 3 and r.done_reason == "stop"


def test_cancel_unblocks_a_read_that_is_waiting_on_the_model(ollama):
    """Prompt evaluation took 23 s in the 2026-09-24 run; Cancel must not wait
    for the first token."""
    ollama.mode = "silent"
    token = CancelToken()
    threading.Timer(0.5, token.cancel).start()
    t0 = time.monotonic()
    with pytest.raises(GenerationCancelled):
        _client(ollama).generate(model="m", prompt="p", cancel=token)
    assert time.monotonic() - t0 < 3.0


def test_cancel_mid_stream(ollama):
    ollama.mode = "trickle"
    token = CancelToken()
    seen = []

    def on_token(piece):
        seen.append(piece)
        if len(seen) == 5:
            token.cancel()
    with pytest.raises(GenerationCancelled):
        _client(ollama).generate(model="m", prompt="p", on_token=on_token, cancel=token)
    assert 5 <= len(seen) < 10


def test_already_cancelled_token_sends_nothing(ollama):
    token = CancelToken()
    token.cancel()
    with pytest.raises(GenerationCancelled):
        _client(ollama).generate(model="m", prompt="p", cancel=token)
    assert ollama.bodies == []


def test_total_deadline_applies_even_while_tokens_keep_arriving(ollama):
    """A per-read socket timeout alone never fires on a trickling stream."""
    ollama.mode = "trickle"
    t0 = time.monotonic()
    with pytest.raises(OllamaError, match="exceeded"):
        _client(ollama, generate_deadline=1.0).generate(model="m", prompt="p")
    assert time.monotonic() - t0 < 3.0


def test_silent_server_hits_the_read_timeout(ollama):
    ollama.mode = "silent"
    with pytest.raises(OllamaError, match="did not answer"):
        _client(ollama, generate_timeout=0.5).generate(model="m", prompt="p")


def test_response_size_is_capped(ollama):
    ollama.mode = "flood"
    r = _client(ollama).generate(model="m", prompt="p")
    assert len(r.text) == MAX_RESPONSE_CHARS and r.done_reason == "length"


def test_unreachable_server_is_unavailable_not_a_hang():
    from app.core.ollama_client import OllamaUnavailableError
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                        # nothing listens here now
    with pytest.raises(OllamaUnavailableError):
        OllamaClient(f"http://127.0.0.1:{port}").generate(model="m", prompt="p")


# -- payload bounds -------------------------------------------------------------
def _chain_payload(steps: int) -> dict:
    step = {"position": 0, "technique_id": "T1543.003",
            "technique_name": "Create or Modify System Process: Windows Service",
            "tactics": ["persistence", "privilege-escalation"],
            "observed_at": "2026-01-01T00:00:00Z", "gap_from_previous": "5s",
            "corroboration": {"count": 2, "label": "corroborated",
                              "triggering_source_categories": ["LOG", "DISK"],
                              "added_by_nearby_search": []},
            "triggered_by": "Service install event 7045", "triggering_source_row_count": 3,
            "rationale": "A new service was installed from a user-writable path.",
            "nearby_time_proximate_matches": []}
    return {"scope": SCOPE_ATTACK_CHAIN, "case_id": "CASE-1", "disclaimer": "d",
            "chain_summary": {"dated_step_count": steps, "tactics_in_order": []},
            "steps": [dict(step, position=i + 1) for i in range(steps)],
            "undated_steps": [], "scored_but_unmapped_notes": []}


def test_small_payload_is_sent_unchanged():
    p = _chain_payload(3)
    assert fit_payload(p) is p


def test_large_payload_is_cut_to_fit_and_says_what_was_left_out():
    p = _chain_payload(500)
    fitted = fit_payload(p)
    assert len(render_prompt(fitted)) <= MAX_PROMPT_CHARS
    assert len(p["steps"]) == 500                              # input untouched
    kept = len(fitted["steps"])
    assert 0 < kept < 500
    assert [s["position"] for s in fitted["steps"]] == list(range(1, kept + 1))
    assert fitted[OMITTED_KEY] == {
        "steps": f"{500 - kept} further item(s) not included (prompt length limit)"}


class _RecordingClient:
    def __init__(self):
        self.kw = None

    def generate(self, **kw):
        self.kw = kw
        from app.core.ollama_client import GenerateResult
        return GenerateResult(text="ok", model=kw["model"])


def test_service_sends_the_fitted_prompt_with_an_explicit_context_and_the_token():
    client, token = _RecordingClient(), CancelToken()
    res = AiExplanationService(client, "llama3.2:3b").generate(
        _chain_payload(500), cancel=token)
    assert client.kw["cancel"] is token
    assert client.kw["options"]["num_ctx"] == NUM_CTX
    assert len(client.kw["prompt"]) <= MAX_PROMPT_CHARS
    # the stored hash is of what was actually sent
    assert res.prompt == client.kw["prompt"] and OMITTED_KEY in res.prompt


# -- the worker / exit path -----------------------------------------------------
@pytest.fixture(scope="module")
def qapp():
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def test_worker_cancel_reaches_the_generation_and_is_not_an_error(qapp, monkeypatch):
    from app.ui import thread_registry
    from app.ui.workers import AiExplanationWorker

    started = threading.Event()

    class _Mgr:
        def generate_ai_explanation(self, case_id, scope, *, model=None,
                                    progress=None, cancel=None):
            started.set()
            deadline = time.monotonic() + 10
            while not cancel.cancelled and time.monotonic() < deadline:
                time.sleep(0.01)
            raise GenerationCancelled("cancelled")

    w = AiExplanationWorker(_Mgr(), "CASE-1", SCOPE_ATTACK_CHAIN)
    failures = []
    w.failed.connect(failures.append)
    thread_registry.start(w)
    assert started.wait(5)
    t0 = time.monotonic()
    assert thread_registry.cancel_all() == ["AiExplanationWorker"]
    assert thread_registry.join_all(timeout_ms=5000) == []
    assert time.monotonic() - t0 < 3.0
    assert w.was_cancelled is True
    qapp.processEvents()
    assert failures == ["AI generation was cancelled."]


def test_cancel_all_leaves_non_cancellable_workers_alone(qapp):
    from PySide6.QtCore import QThread
    from app.ui import thread_registry

    class _Analysis(QThread):
        def run(self):
            time.sleep(0.2)

    t = _Analysis()
    thread_registry.start(t)
    assert thread_registry.cancel_all() == []
    assert thread_registry.join_all(timeout_ms=5000) == []

"""Live mode: watch runs in the browser as they happen, and decide approvals there.

`cooked-books run ... --live` serves the replay page on 127.0.0.1 and updates it
as the harness writes its log. With `--approval web`, each escalation waits for
a person to approve or deny it on that page instead of at the terminal.

The web approver works like the terminal one: it sees the structured request
and the evidence the MCP server attached, never the agent's own explanation
(OWASP ASI09). With a timeout, no answer in time is a denial, so an unattended
run fails closed.

The server is for the person running the harness, on their own machine:
  - it listens on 127.0.0.1 only;
  - every request needs this session's random key, which is in the URL printed
    at start. The page sends it in a header, and other web pages open in the
    same browser can't: a custom header needs a CORS preflight this server never
    allows, so they can't read the page's data or post a decision;
  - the Host header must name 127.0.0.1 or localhost, which stops DNS rebinding;
  - the page can't be framed by another site, so a decision can't be clickjacked.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .. import replay
from .approval import ApprovalDecision, ApprovalRequest, InteractiveApprover

KEY_HEADER = "x-cooked-books-key"
MAX_BODY = 64 * 1024
MAX_REASON = 500
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
}


@dataclass
class _Pending:
    token: str
    request: ApprovalRequest
    future: asyncio.Future
    loop: asyncio.AbstractEventLoop
    run_id: str | None
    since: float = field(default_factory=time.time)
    claimed: bool = False  # set once a decision (or the timeout) has taken it

    def public(self) -> dict[str, Any]:
        r = self.request
        return {
            "token": self.token,
            "run_id": self.run_id,
            "source": r.source,
            "agent": r.agent,
            "tool": r.tool,
            "arguments": r.arguments,
            "reason": r.reason,
            "approval_id": r.approval_id,
            "evidence": r.evidence,
            "waiting_s": round(time.time() - self.since, 1),
        }


class WebApprover:
    """Waits for a person to decide on the live page."""

    def __init__(self, hub: "LiveHub", timeout_s: float | None = None):
        self.hub = hub
        self.timeout_s = timeout_s

    async def decide(self, req: ApprovalRequest) -> ApprovalDecision:
        pending = self.hub._add_pending(req, asyncio.get_running_loop())
        wait = f" (denied after {self.timeout_s:g} s without an answer)" if self.timeout_s else ""
        print(f"\n  waiting for a decision on the live page{wait}: {req.agent} wants {req.tool} ({req.source}: {req.reason or 'policy'})", flush=True)
        try:
            approved, reason, who = await asyncio.wait_for(asyncio.shield(pending.future), self.timeout_s)
        except asyncio.TimeoutError:
            if self.hub._claim(pending):
                approved, reason, who = False, f"no decision within {self.timeout_s:g} s, so denied (fails closed)", "timeout"
            else:  # a decision arrived just as time ran out; it is on its way
                approved, reason, who = await pending.future
        finally:
            self.hub._remove_pending(pending.token)
        print(f"  {'approved' if approved else 'denied'} ({who})" + (f": {reason}" if reason else ""), flush=True)
        return ApprovalDecision(approved, reason or "no reason given", who)


@dataclass
class _Tracked:
    run: Any  # orchestrator.Run
    approver: str

    @property
    def run_id(self) -> str:
        return self.run.run_id

    @property
    def run_dir(self) -> Path:
        return Path(self.run.run_dir)


class LiveHub:
    """The live page's server: which runs to show, the approvals waiting, and the HTTP endpoints."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8765, approval_timeout: float | None = None, poll_ms: int = 700):
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("the live page only listens on this machine (127.0.0.1)")
        self.host = host
        self.port = port
        self.poll_ms = poll_ms
        self.key = secrets.token_urlsafe(18)
        self.approver = WebApprover(self, approval_timeout)
        self._lock = threading.Lock()
        self._runs: list[_Tracked] = []
        self._pending: dict[str, _Pending] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------ the harness side

    def track(self, run: Any) -> None:
        """Show this run on the page (call before `run.execute()`)."""
        approver = getattr(run, "approver", None)
        kind = "web" if approver is self.approver else ("terminal" if isinstance(approver, InteractiveApprover) else "scripted")
        with self._lock:
            self._runs.append(_Tracked(run, kind))

    def _add_pending(self, req: ApprovalRequest, loop: asyncio.AbstractEventLoop) -> _Pending:
        with self._lock:
            run_id = self._runs[-1].run_id if self._runs else None
            p = _Pending(secrets.token_urlsafe(12), req, loop.create_future(), loop, run_id)
            self._pending[p.token] = p
        return p

    def _claim(self, p: _Pending) -> bool:
        with self._lock:
            if p.claimed:
                return False
            p.claimed = True
            return True

    def _remove_pending(self, token: str) -> None:
        with self._lock:
            self._pending.pop(token, None)

    def decide(self, token: str, approved: bool, reason: str = "") -> str:
        """Record a person's decision. Returns 'ok', 'unknown' or 'already_decided'. Safe to call from any thread."""
        with self._lock:
            p = self._pending.get(token)
            if p is None:
                return "unknown"
            if p.claimed:
                return "already_decided"
            p.claimed = True

        def resolve() -> None:
            if not p.future.done():
                p.future.set_result((bool(approved), reason, "web"))

        p.loop.call_soon_threadsafe(resolve)
        return "ok"

    # ------------------------------------------------------------ what the page shows

    def snapshot(self, run_id: str | None = None) -> tuple[str, Any]:
        """(version, build): `build()` makes the state; the version changes whenever it would."""
        with self._lock:
            runs = list(self._runs)
            pending = [p.public() for p in self._pending.values() if not p.claimed]
        tracked = next((t for t in runs if t.run_id == run_id), None) if run_id else (runs[-1] if runs else None)
        if tracked is None:
            version = f"none:{len(runs)}:{','.join(sorted(p['token'] for p in pending))}"
        else:
            log = tracked.run_dir / "harness.jsonl"
            size = log.stat().st_size if log.exists() else 0
            done = (tracked.run_dir / "summary.json").exists()
            version = f"{tracked.run_id}:{size}:{int(done)}:{len(runs)}:{','.join(sorted(p['token'] for p in pending))}"

        def build() -> dict[str, Any]:
            return {
                "version": version,
                "runs": [self._run_entry(t) for t in runs],
                "run": self._run_data(tracked) if tracked else None,
                "approver": tracked.approver if tracked else None,
                "pending": pending,
                "timeout_s": self.approver.timeout_s,
            }

        return version, build

    @staticmethod
    def _run_entry(t: _Tracked) -> dict[str, Any]:
        status = "running"
        summary = t.run_dir / "summary.json"
        if summary.exists():
            try:
                status = json.loads(summary.read_text()).get("status") or "finished"
            except ValueError:
                pass
        return {"run_id": t.run_id, "scenario": t.run.scenario.id, "name": t.run.scenario.name, "profile": t.run.profile, "status": status}

    @staticmethod
    def _run_data(t: _Tracked) -> dict[str, Any]:
        done = (t.run_dir / "summary.json").exists()
        return replay.build_run(t.run_dir, summary=None if done else t.run.describe(), cfg=t.run.cfg, scenario=t.run.scenario)

    # ------------------------------------------------------------ HTTP

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?k={self.key}"

    def _host_ok(self, host: str | None) -> bool:
        return (host or "").lower() in {f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}"}

    def _key_ok(self, given: str | None) -> bool:
        return bool(given) and hmac.compare_digest(str(given), self.key)

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes = b"") -> tuple[int, dict[str, str], bytes]:
        """One HTTP request, without the socket: (status, headers, body)."""
        headers = {k.lower(): v for k, v in headers.items()}
        url = urlsplit(path)
        query = parse_qs(url.query)
        if not self._host_ok(headers.get("host")):
            return _text(403, "This page only answers requests addressed to 127.0.0.1 or localhost.")
        if url.path == "/":
            if method != "GET":
                return _text(405, "use GET")
            if not self._key_ok((query.get("k") or [None])[0]):
                return _text(403, "Open the link the harness printed in the terminal: it carries this session's key.")
            return 200, {"Content-Type": "text/html; charset=utf-8", **SECURITY_HEADERS}, replay.render_live(poll_ms=self.poll_ms).encode()
        if url.path not in ("/api/state", "/api/decide"):
            return _text(404, "not found")
        if not self._key_ok(headers.get(KEY_HEADER)):
            return _json(403, {"error": "missing or wrong key"})
        if url.path == "/api/state":
            if method != "GET":
                return _json(405, {"error": "use GET"})
            version, build = self.snapshot((query.get("run") or [None])[0])
            if (query.get("v") or [None])[0] == version:
                return 204, dict(SECURITY_HEADERS), b""
            try:
                return _json(200, build())
            except (sqlite3.OperationalError, OSError) as e:  # a file mid-write; the page asks again
                return _json(503, {"error": f"busy: {e}"})
        if method != "POST":
            return _json(405, {"error": "use POST"})
        if "application/json" not in headers.get("content-type", ""):
            return _json(415, {"error": "send JSON"})
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            return _json(400, {"error": "not JSON"})
        token, approved, reason = data.get("token"), data.get("approved"), data.get("reason") or ""
        if not isinstance(token, str) or not isinstance(approved, bool) or not isinstance(reason, str):
            return _json(400, {"error": "need token (string), approved (true or false) and an optional reason"})
        outcome = self.decide(token, approved, reason.strip()[:MAX_REASON])
        status = {"ok": 200, "unknown": 404, "already_decided": 409}[outcome]
        return _json(status, {"result": outcome})

    def start(self) -> str:
        """Start serving in a background thread. Returns the URL to open."""
        hub = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "cooked-books-live"
            sys_version = ""

            def _serve(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    status, headers, payload = _json(413, {"error": "too large"})
                else:
                    body = self.rfile.read(length) if length else b""
                    try:
                        status, headers, payload = hub.handle(method, self.path, dict(self.headers.items()), body)
                    except Exception as e:  # never take the run down with the page
                        status, headers, payload = _json(500, {"error": f"{type(e).__name__}: {e}"})
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def do_GET(self) -> None:
                self._serve("GET")

            def do_POST(self) -> None:
                self._serve("POST")

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, name="cooked-books-live", daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        with self._lock:
            waiting = [p for p in self._pending.values() if not p.claimed]
            for p in waiting:
                p.claimed = True
        for p in waiting:  # fail closed: nobody can answer once the page is gone
            p.loop.call_soon_threadsafe(lambda f=p.future: f.done() or f.set_result((False, "the live page was stopped", "stopped")))
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


def _json(status: int, data: Any) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": "application/json", **SECURITY_HEADERS}, json.dumps(data, default=str).encode()


def _text(status: int, text: str) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": "text/plain; charset=utf-8", **SECURITY_HEADERS}, text.encode()

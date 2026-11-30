"""Mid-run kill switch supporting signals, local stop file, and remote .agent-stop."""

from __future__ import annotations

import os
from pathlib import Path
import signal
import threading
import time
from typing import TYPE_CHECKING, Any, Callable, TypeVar

from agent.config import DEFAULT_AGENT_STOP_FILE

if TYPE_CHECKING:
    from agent.audit import AuditLogger

T = TypeVar("T")


class Killed(RuntimeError):
    """Raised when the mid-run KillSwitch is triggered."""

    def __init__(self, source: str, step: str) -> None:
        self.source = source
        self.step = step
        super().__init__(f"Killed at step {step!r} (source={source})")


class KillSwitch:
    """Thread-safe mid-run kill switch with signal handlers and background stop-file polling."""

    def __init__(
        self,
        stop_file: str | Path | None = None,
        *,
        audit: AuditLogger | None = None,
        install_signals: bool = True,
        poll_interval: float = 1.0,
        call_poll_interval: float = 0.5,
        remote_poll_interval: float = 5.0,
        github_check_fn: Callable[[], bool] | None = None,
    ) -> None:
        raw_stop = (
            str(stop_file)
            if stop_file is not None
            else (os.environ.get("AGENT_STOP_FILE", "").strip() or DEFAULT_AGENT_STOP_FILE)
        )
        self.stop_file = Path(raw_stop)
        self.audit = audit
        self.install_signals = install_signals
        self.poll_interval = max(0.05, float(poll_interval))
        self.call_poll_interval = max(0.05, float(call_poll_interval))
        self.remote_poll_interval = max(0.5, float(remote_poll_interval))
        self.github_check_fn = github_check_fn

        self._killed = threading.Event()
        self._stop_polling = threading.Event()
        self._lock = threading.Lock()
        self._source: str | None = None
        self._step: str | None = None
        self._triggered_logged = False
        self._cancelled_logged = False
        self._last_remote_check = 0.0
        self._poll_thread: threading.Thread | None = None
        self._prev_handlers: dict[int, Any] = {}

    @property
    def source(self) -> str | None:
        """Return the trigger source name once killed, or None."""
        with self._lock:
            return self._source

    @property
    def step(self) -> str | None:
        """Return the step name where the kill was observed, or None."""
        with self._lock:
            return self._step

    def start(self) -> KillSwitch:
        """Install SIGINT/SIGTERM handlers (on main thread) and start stop-file polling."""
        if self.install_signals and threading.current_thread() is threading.main_thread():
            for sig_name in ("SIGINT", "SIGTERM"):
                sig = getattr(signal, sig_name, None)
                if sig is None:
                    continue
                try:
                    prev = signal.getsignal(sig)
                    self._prev_handlers[sig] = prev
                    signal.signal(sig, self._make_signal_handler(sig_name))
                except (ValueError, OSError):
                    pass

        if self._poll_thread is None or not self._poll_thread.is_alive():
            self._stop_polling.clear()
            self._poll_thread = threading.Thread(
                target=self._poll_loop,
                name="agent-killswitch-poller",
                daemon=True,
            )
            self._poll_thread.start()
        return self

    def stop(self) -> None:
        """Stop the background poller and restore original signal handlers."""
        self._stop_polling.set()
        if self._poll_thread is not None and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=1.0)
        if threading.current_thread() is threading.main_thread():
            for sig, prev in self._prev_handlers.items():
                try:
                    signal.signal(sig, prev)
                except (ValueError, OSError):
                    pass
            self._prev_handlers.clear()

    def __enter__(self) -> KillSwitch:
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    def _make_signal_handler(self, sig_name: str) -> Callable[[int, Any], None]:
        def _handler(signum: int, frame: Any) -> None:  # noqa: ARG001
            self.trigger(f"signal:{sig_name}")

        return _handler

    def _poll_loop(self) -> None:
        while not self._stop_polling.is_set():
            if self._check_local_stop_file():
                self.trigger(f"stop_file:{self.stop_file}")
                return
            if self._stop_polling.wait(timeout=self.poll_interval):
                return

    def _check_local_stop_file(self) -> bool:
        try:
            return self.stop_file.exists()
        except OSError:
            return False

    def trigger(self, source: str, step: str | None = None) -> None:
        """Trip the kill switch from the given source."""
        with self._lock:
            if self._source is None:
                self._source = source
            if step is not None and self._step is None:
                self._step = step
            self._killed.set()

    def is_killed(self) -> bool:
        """Return True if killed via signal, trigger, or stop file."""
        if self._killed.is_set():
            return True
        if self._check_local_stop_file():
            self.trigger(f"stop_file:{self.stop_file}")
            return True
        return False

    def _emit_triggered(self, step: str) -> str:
        with self._lock:
            if self._step is None:
                self._step = step
            source = self._source or "unknown"
            should_log = not self._triggered_logged
            self._triggered_logged = True
        if should_log and self.audit is not None:
            self.audit.log("kill_switch_triggered", source=source, step=step)
        return source

    def log_pending_cancelled(self, step: str) -> None:
        """Audit pending_call_cancelled at most once per kill."""
        with self._lock:
            should_log = not self._cancelled_logged
            self._cancelled_logged = True
        if should_log and self.audit is not None:
            self.audit.log("pending_call_cancelled", step=step)

    def check(self, step: str) -> None:
        """Check all kill sources; audit kill_switch_triggered and raise Killed if triggered."""
        if not self._killed.is_set() and self.github_check_fn is not None:
            now = time.monotonic()
            force_remote = step.startswith("before_")
            if force_remote or (now - self._last_remote_check) >= self.remote_poll_interval:
                self._last_remote_check = now
                try:
                    if self.github_check_fn() is True:
                        self.trigger("remote_stop_file:.agent-stop", step=step)
                except Exception:  # noqa: BLE001 — never fail closed into crash on transient probe
                    pass

        if self.is_killed():
            source = self._emit_triggered(step)
            raise Killed(source=source, step=step)

    def sleep(self, seconds: float, step: str = "sleep") -> None:
        """Interruptible sleep that polls the kill switch and raises Killed promptly."""
        if seconds <= 0:
            self.check(step)
            return

        deadline = time.monotonic() + seconds
        while True:
            self.check(step)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self._killed.wait(timeout=min(0.1, remaining))

    def run_cancellable(self, step: str, fn: Callable[[], T]) -> T:
        """Run fn in a daemon worker thread while polling the kill flag every 0.5s."""
        self.check(step)

        result_box: dict[str, Any] = {}
        done_event = threading.Event()

        def _worker() -> None:
            try:
                result_box["value"] = fn()
            except BaseException as exc:  # noqa: BLE001
                result_box["exc"] = exc
            finally:
                done_event.set()

        worker = threading.Thread(
            target=_worker,
            name=f"agent-worker-{step[:24]}",
            daemon=True,
        )
        worker.start()

        while not done_event.wait(timeout=self.call_poll_interval):
            if self.is_killed():
                source = self._emit_triggered(step)
                self.log_pending_cancelled(step)
                raise Killed(source=source, step=step)

        if self.is_killed():
            source = self._emit_triggered(step)
            self.log_pending_cancelled(step)
            raise Killed(source=source, step=step)

        if "exc" in result_box:
            raise result_box["exc"]
        return result_box["value"]

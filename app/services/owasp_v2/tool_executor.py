"""OWASP Pipeline V2 — Sequential Real Tool Executor.

Executes one tool at a time inside `sentinel_kali` using argument arrays
(`shell=False` via `/api/exec` background jobs), captures real tool version,
start/end timestamps, duration, exit code, full stdout/stderr, and timeout
details, and supports immediate process-group cancellation on scan cancel.

Never simulates execution or discards partial results on timeout/cancellation.
"""

from __future__ import annotations

import logging
import shlex
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

import requests

from app.kali_bridge import _candidate_kali_urls, _sanitize_terminal_output, run_tool_on_kali

logger = logging.getLogger("sentinel.owasp_v2.executor")

_HEADERS = {"ngrok-skip-browser-warning": "true"}


@dataclass
class ToolExecutionRecord:
    """Complete execution telemetry and raw output for a single tool invocation."""

    tool_name: str
    category: str
    phase_number: int
    phase_name: str
    target_used: str = ""
    command_args: list[str] = field(default_factory=list)
    command_display: str = ""
    tool_version: str = ""
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    duration_seconds: float = 0.0
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    status: str = "PENDING"  # COMPLETED, FAILED, TIMEOUT, SKIPPED, CANCELLED
    timeout_seconds: Optional[int] = None  # None or 0 = no artificial tool timeout
    timeout_hit: bool = False
    partial_results_preserved: bool = False
    skip_reason: str = ""
    error_message: str = ""
    kali_job_id: str = ""

    @property
    def is_terminal(self) -> bool:
        return self.status in ("COMPLETED", "FAILED", "TIMEOUT", "SKIPPED", "CANCELLED")


def probe_tool_version(binary_name: str, version_args: list[str]) -> str:
    """Probe the actual tool binary version inside sentinel_kali."""
    try:
        cmd = " ".join(shlex.quote(a) for a in [binary_name, *version_args])
        res = run_tool_on_kali(cmd, timeout=10)
        combined = ((res.get("stdout") or "") + "\n" + (res.get("stderr") or "")).strip()
        for line in combined.splitlines():
            clean = line.strip()
            if clean:
                return clean[:180]
    except Exception as exc:
        logger.debug("Version probe failed for %s: %s", binary_name, exc)
    return "unknown"


def _select_active_kali_url() -> Optional[str]:
    """Return the first reachable Kali MCP base URL."""
    for base_url in _candidate_kali_urls():
        try:
            r = requests.get(f"{base_url}/live", headers=_HEADERS, timeout=2.5)
            if r.status_code == 200:
                return base_url
        except Exception:
            continue
    return None


def _cancel_kali_job(base_url: str, job_id: str) -> None:
    """Best-effort cancellation of a running Kali background job."""
    try:
        requests.post(f"{base_url}/api/jobs/{job_id}/cancel", headers=_HEADERS, timeout=5)
    except Exception as exc:
        logger.debug("Failed to cancel Kali job %s: %s", job_id, exc)


def _fetch_kali_job_output(base_url: str, job_id: str, job_meta: Optional[dict] = None) -> tuple[str, str]:
    """Fetch complete captured stdout and stderr lines from a Kali job."""
    try:
        resp = requests.get(
            f"{base_url}/api/jobs/{job_id}/output?lines=1000000",
            headers=_HEADERS,
            timeout=30,
        )
        if resp.status_code == 200:
            data = resp.json()
            stdout_lines = data.get("stdout") or []
            stderr_lines = data.get("stderr") or []
            out = "\n".join(str(x) for x in stdout_lines)
            if job_meta and job_meta.get("output_truncated") and job_meta.get("output_path"):
                from app.kali_bridge import read_full_kali_job_log
                full_log = read_full_kali_job_log(str(job_meta["output_path"]))
                if full_log and len(full_log) > len(out):
                    out = full_log
            out = _sanitize_terminal_output(out)
            err = _sanitize_terminal_output("\n".join(str(x) for x in stderr_lines))
            return out, err
    except Exception as exc:
        logger.warning("Failed reading Kali job output %s: %s", job_id, exc)
    return "", ""


def execute_tool_sequentially(
    tool_name: str,
    category: str,
    phase_number: int,
    phase_name: str,
    binary_name: str,
    version_args: list[str],
    command_args: list[str],
    target_used: str,
    timeout_seconds: Optional[int] = None,
    is_cancelled_fn: Optional[Callable[[], bool]] = None,
    is_skipped_fn: Optional[Callable[[], bool]] = None,
) -> ToolExecutionRecord:
    """Execute one tool inside sentinel_kali and wait until terminal state.

    Uses `/api/exec` (`background=True`, `shell=False`) so:
    - Argument arrays are passed directly without shell interpolation.
    - Tools run naturally to completion without artificial timeouts unless explicitly requested.
    - Mid-tool cancellation terminates the Kali job cleanly and preserves partial output.
    """
    has_explicit_timeout = bool(timeout_seconds and timeout_seconds > 0)
    kali_job_timeout = int(timeout_seconds) if has_explicit_timeout else 604800  # 7d Kali job manager max

    record = ToolExecutionRecord(
        tool_name=tool_name,
        category=category,
        phase_number=phase_number,
        phase_name=phase_name,
        target_used=target_used,
        command_args=list(command_args),
        command_display=shlex.join(command_args),
        timeout_seconds=int(timeout_seconds) if has_explicit_timeout else 0,
    )

    if is_cancelled_fn and is_cancelled_fn():
        now = datetime.now(timezone.utc)
        record.status = "CANCELLED"
        record.start_time = now
        record.end_time = now
        record.error_message = "Cancelled before tool start."
        return record

    if is_skipped_fn and is_skipped_fn():
        now = datetime.now(timezone.utc)
        record.status = "SKIPPED"
        record.start_time = now
        record.end_time = now
        record.skip_reason = "Manually skipped by user before tool start."
        return record

    base_url = _select_active_kali_url()
    if not base_url:
        now = datetime.now(timezone.utc)
        record.status = "FAILED"
        record.start_time = now
        record.end_time = now
        record.exit_code = -1
        record.error_message = "sentinel_kali container is unreachable."
        return record

    # Capture real tool version prior to execution
    record.tool_version = probe_tool_version(binary_name, version_args)
    record.start_time = datetime.now(timezone.utc)
    start_mono = time.monotonic()

    try:
        # Close stdin with </dev/null via positional exec so pipe-aware scanners
        # (httpx, nuclei, katana, subfinder, dalfox) never block waiting for stdin EOF.
        exec_argv = (
            command_args
            if (command_args and command_args[0] in ("sh", "/bin/sh", "bash"))
            else ["sh", "-c", 'exec "$@" </dev/null', "_", *command_args]
        )
        start_resp = requests.post(
            f"{base_url}/api/exec",
            json={
                "command": exec_argv,
                "shell": False,
                "background": True,
                "timeout": kali_job_timeout,
            },
            headers=_HEADERS,
            timeout=15,
        )
        start_resp.raise_for_status()
        job_data = start_resp.json()
        job_id = str(job_data.get("job_id") or "")
        record.kali_job_id = job_id

        if not job_id:
            raise RuntimeError(f"Kali /api/exec did not return a job_id: {job_data}")

        # Poll Kali job until terminal state or cancellation
        terminal_statuses = {"succeeded", "failed", "canceled", "timed_out", "orphaned"}
        job_meta: dict = {}
        cancelled_mid_run = False
        skipped_mid_run = False

        while True:
            if is_cancelled_fn and is_cancelled_fn():
                cancelled_mid_run = True
                _cancel_kali_job(base_url, job_id)
                time.sleep(0.4)
                break

            if is_skipped_fn and is_skipped_fn():
                skipped_mid_run = True
                _cancel_kali_job(base_url, job_id)
                time.sleep(0.4)
                break

            try:
                poll_resp = requests.get(
                    f"{base_url}/api/jobs/{job_id}",
                    headers=_HEADERS,
                    timeout=10,
                )
                if poll_resp.status_code == 200:
                    job_meta = poll_resp.json()
                    if str(job_meta.get("status", "")).lower() in terminal_statuses:
                        break
            except Exception as poll_exc:
                logger.debug("Transient poll error for job %s: %s", job_id, poll_exc)

            # Failsafe wall-clock guard only when an explicit timeout was requested
            if has_explicit_timeout and (time.monotonic() - start_mono) > (int(timeout_seconds) + 15):
                _cancel_kali_job(base_url, job_id)
                record.timeout_hit = True
                break

            time.sleep(1.0)

        # Fetch complete stdout/stderr even on timeout or cancel (never silently discard)
        stdout_text, stderr_text = _fetch_kali_job_output(base_url, job_id, job_meta)
        record.stdout = stdout_text
        record.stderr = stderr_text
        record.end_time = datetime.now(timezone.utc)
        record.duration_seconds = round(time.monotonic() - start_mono, 2)
        record.exit_code = job_meta.get("return_code")

        kali_status = str(job_meta.get("status") or "").lower()
        has_partial = bool(stdout_text or stderr_text)

        if skipped_mid_run:
            record.status = "SKIPPED"
            record.skip_reason = "Manually skipped by user during execution."
            record.partial_results_preserved = has_partial
            record.error_message = ""
        elif cancelled_mid_run or kali_status == "canceled":
            record.status = "CANCELLED"
            record.partial_results_preserved = has_partial
            record.error_message = "Scan cancelled by user."
        elif record.timeout_hit or bool(job_meta.get("timed_out")) or kali_status == "timed_out":
            record.status = "TIMEOUT"
            record.timeout_hit = True
            record.partial_results_preserved = has_partial
            record.error_message = f"Tool exceeded independent timeout of {timeout_seconds}s."
        elif kali_status == "failed":
            # Tools like nikto/wpscan/testssl/gobuster can return non-zero exit codes when finding issues or partial warnings
            if record.exit_code == 127 or ": not found" in stderr_text:
                record.status = "FAILED"
                record.error_message = f"Executable not found in sentinel_kali: {binary_name}"
            elif stdout_text and record.exit_code in (1, 2, 3, 4, 5):
                record.status = "COMPLETED"
            else:
                record.status = "FAILED"
                record.partial_results_preserved = has_partial
                record.error_message = (
                    job_meta.get("error")
                    or (stderr_text[:500] if stderr_text else f"Exited with code {record.exit_code}")
                )
        elif kali_status == "orphaned":
            record.status = "FAILED"
            record.partial_results_preserved = has_partial
            record.error_message = "Kali job orphaned due to container restart."
        else:
            record.status = "COMPLETED"

    except Exception as exc:
        record.end_time = datetime.now(timezone.utc)
        record.duration_seconds = round(time.monotonic() - start_mono, 2)
        record.status = "FAILED"
        record.error_message = str(exc)[:500]
        logger.exception("[V2] Execution error for tool '%s': %s", tool_name, exc)

    return record


def create_skipped_record(
    tool_name: str,
    category: str,
    phase_number: int,
    phase_name: str,
    target_used: str,
    reason: str,
) -> ToolExecutionRecord:
    """Create a record for a skipped inapplicable tool with exact skip reason."""
    now = datetime.now(timezone.utc)
    return ToolExecutionRecord(
        tool_name=tool_name,
        category=category,
        phase_number=phase_number,
        phase_name=phase_name,
        target_used=target_used,
        status="SKIPPED",
        skip_reason=reason,
        start_time=now,
        end_time=now,
        duration_seconds=0.0,
    )

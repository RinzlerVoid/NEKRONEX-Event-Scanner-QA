"""One-shot GitHub Actions worker for private NEKRONEX Event Studio JAR scans.

The workflow input is only a fresh, one-run opaque worker reference. File bytes are fetched at run
 time over the authenticated Edge Function worker endpoint, scanned in the
 ephemeral runner, then a minimal verdict is posted back. No file or signed
 URL is sent in workflow inputs, logs, artifacts, or caches.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import base64
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

try:  # Support both direct script execution and package-based unit tests.
    from .jar_validator import ScanRejected, validate_event_jar
except ImportError:  # pragma: no cover - exercised by the GitHub Actions entrypoint
    from jar_validator import ScanRejected, validate_event_jar

MAX_BYTES = 128 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024
# Base64-encoded standard EICAR test string. It is generated only in a temporary
# directory to verify ClamAV signatures; it is never uploaded or committed.
EICAR_B64 = "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="


SAFE_ERROR_STAGES = {
    "configuration", "download", "jar_validation", "signature_update",
    "engine_version", "eicar_self_test", "virus_scan", "result_report",
}

SAFE_ERROR_CODES = {
    "WORKER_ERROR", "CONFIG_INVALID", "ENDPOINT_UNREACHABLE", "DOWNLOAD_FAILED",
    "DOWNLOAD_INVALID_METADATA", "DOWNLOAD_HASH_MISMATCH", "JAR_REJECTED",
    "CVDUPDATE_NOT_INSTALLED", "CVDUPDATE_CONFIG_FAILED", "CVDUPDATE_TIMEOUT",
    "CVDUPDATE_RATE_LIMITED", "CVDUPDATE_BLOCKED", "CVDUPDATE_DNS",
    "CVDUPDATE_EXIT_NONZERO", "CLAMAV_DATABASE_MISSING", "CLAMAV_NOT_INSTALLED",
    "CLAMAV_VERSION_FAILED", "EICAR_SELF_TEST_FAILED", "CLAMAV_SCAN_FAILED",
    "CLAMAV_SCAN_TIMEOUT", "RESULT_REJECTED", "DAILY_UNCONFIRMED", "UNEXPECTED_WORKER_ERROR",
}


class WorkerError(Exception):
    """Safe worker failure carrying only a server-allow-listed diagnostic code."""

    def __init__(self, message: str, code: str = "WORKER_ERROR") -> None:
        super().__init__(message)
        self.code = code if code in SAFE_ERROR_CODES else "WORKER_ERROR"


class PhaseTimeout(WorkerError):
    """Raised by the Linux watchdog; must not be swallowed by fallback."""


class WorkerBudget:
    """Reserve a separate reporting window before the runner can stop us."""

    def __init__(self, require_job_clock: bool = False):
        now = time.monotonic_ns()
        raw = os.environ.get("NEKRONEX_JOB_STARTED_MONOTONIC_NS")
        if raw is None and not require_job_clock:
            started = now
        elif raw is not None and raw.isascii() and raw.isdecimal() and len(raw) <= 20:
            started = int(raw)
        else:
            raise WorkerError("Runner monotonic start is missing", "CONFIG_INVALID")
        elapsed = now - started
        if elapsed < 0 or elapsed >= 300_000_000_000:
            raise WorkerError("No time to start processing after runner setup", "CONFIG_INVALID")
        self.work_deadline = min(now + 1_200_000_000_000, started + 1_500_000_000_000)
        self.report_deadline = self.work_deadline + 90_000_000_000

    @contextmanager
    def phase(self, seconds: float, error_code: str, *, report: bool = False):
        """Bound socket I/O and subprocess waits, including slow buffered reads."""
        deadline = self.report_deadline if report else self.work_deadline
        duration = min(seconds, (deadline - time.monotonic_ns()) / 1_000_000_000)
        if duration <= 0:
            raise PhaseTimeout("Worker time budget exhausted", error_code)
        if not hasattr(signal, "setitimer") or signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
            raise WorkerError("Worker watchdog unavailable", "CONFIG_INVALID")

        def timed_out(_signum, _frame):
            raise PhaseTimeout("Worker stage time budget exhausted", error_code)

        old_handler = signal.signal(signal.SIGALRM, timed_out)
        try:
            signal.setitimer(signal.ITIMER_REAL, duration)
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)


def _request_json(url: str, token: str, payload: dict[str, Any], timeout: int = 30) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=raw,
        headers={
            "content-type": "application/json",
            "x-nekronex-worker-token": token,
            "cache-control": "no-store",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(32 * 1024)
            try:
                parsed = json.loads(body.decode("utf-8")) if body else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = {}
            return response.status, parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        body = exc.read(8 * 1024)
        try:
            parsed = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = {}
        return exc.code, parsed if isinstance(parsed, dict) else {}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WorkerError("The private scanner endpoint could not be reached", "ENDPOINT_UNREACHABLE") from exc


def download_quarantine_asset(endpoint: str, token: str, worker_ref: str, destination: Path) -> tuple[str, int, str, list[dict[str, Any]]]:
    raw = json.dumps({"action": "worker-download", "workerRef": worker_ref}, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        endpoint,
        data=raw,
        headers={
            "content-type": "application/json",
            "x-nekronex-worker-token": token,
            "cache-control": "no-store",
        },
        method="POST",
    )
    digest = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=150) as response:
            if response.status != 200:
                raise WorkerError("The quarantine download was rejected", "DOWNLOAD_FAILED")
            declared = response.headers.get("content-length", "")
            expected_sha = response.headers.get("x-nekronex-sha256", "").lower()
            loader = response.headers.get("x-nekronex-loader", "").lower()
            mime = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            raw_part_sizes = response.headers.get("x-nekronex-part-sizes", "")
            try:
                part_sizes = [int(value) for value in raw_part_sizes.split(",")]
            except ValueError as exc:
                raise WorkerError("The quarantine download has invalid part boundaries") from exc
            if not 1 <= len(part_sizes) <= 4 or any(size < 1 or size > 40 * 1024 * 1024 for size in part_sizes):
                raise WorkerError("The quarantine download has invalid part boundaries")
            if not declared.isdecimal() or not (1 <= int(declared) <= MAX_BYTES):
                raise WorkerError("The quarantine download has an invalid size")
            expected_bytes = int(declared)
            if sum(part_sizes) != expected_bytes:
                raise WorkerError("The quarantine part boundaries do not match the declared file size")
            if len(expected_sha) != 64 or any(ch not in "0123456789abcdef" for ch in expected_sha):
                raise WorkerError("The quarantine download has an invalid SHA-256 header")
            if loader not in {"fabric", "forge", "neoforge", "quilt"} or mime != "application/java-archive":
                raise WorkerError("The quarantine download metadata is invalid")
            part_digests = [hashlib.sha256() for _ in part_sizes]
            part_index = 0
            part_remaining = part_sizes[0]
            with destination.open("xb") as output:
                while True:
                    chunk = response.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > expected_bytes or total > MAX_BYTES:
                        raise WorkerError("The quarantine download exceeded its declared size")
                    digest.update(chunk)
                    output.write(chunk)
                    cursor = 0
                    while cursor < len(chunk):
                        if part_index >= len(part_digests):
                            raise WorkerError("The quarantine download exceeded its part boundaries")
                        take = min(part_remaining, len(chunk) - cursor)
                        part_digests[part_index].update(chunk[cursor:cursor + take])
                        cursor += take
                        part_remaining -= take
                        if part_remaining == 0:
                            part_index += 1
                            if part_index < len(part_sizes):
                                part_remaining = part_sizes[part_index]
                output.flush()
                os.fsync(output.fileno())
            actual_sha = digest.hexdigest()
            if total != expected_bytes or actual_sha != expected_sha or part_index != len(part_sizes):
                raise WorkerError("The quarantine file failed its length or SHA-256 check")
            part_hashes = [{"part_index": index, "sha256": item.hexdigest()} for index, item in enumerate(part_digests)]
            return actual_sha, total, loader, part_hashes
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403, 404, 409, 422}:
            raise WorkerError("The quarantine download was not authorized or is no longer pending", "DOWNLOAD_FAILED") from exc
        raise WorkerError("The quarantine download failed", "DOWNLOAD_FAILED") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WorkerError("The quarantine download failed", "DOWNLOAD_FAILED") from exc


def _run_checked(command: list[str], timeout: int, generic_error: str, error_code: str = "WORKER_ERROR") -> subprocess.CompletedProcess[str]:
    # Never pass the worker bearer token or private endpoint URL to ClamAV
    # subprocesses. The Python process uses them only for the authenticated
    # Edge Function requests; antivirus binaries receive a minimal clean env.
    child_env = {key: value for key, value in os.environ.items()
                 if key not in {"NEKRONEX_EVENT_WORKER_TOKEN", "NEKRONEX_EVENT_FUNCTION_URL"}}
    try:
        result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=timeout, env=child_env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkerError(generic_error, error_code) from exc
    return result


def _signature_update_failure_code(result: subprocess.CompletedProcess[str]) -> str:
    # Translate updater output to a small allow-list. Never print mirror URLs,
    # response bodies, local paths, or arbitrary subprocess output in Actions.
    output = ((result.stdout or "") + "\n" + (result.stderr or "")).lower()
    if "429" in output or "too many requests" in output or "cooldown" in output or "cool-down" in output:
        return "CVDUPDATE_RATE_LIMITED"
    if "403" in output or "forbidden" in output or "blocked" in output:
        return "CVDUPDATE_BLOCKED"
    if "dns" in output or "servfail" in output or "name or service not known" in output or "temporary failure in name resolution" in output:
        return "CVDUPDATE_DNS"
    if "timed out" in output or "timeout" in output:
        return "CVDUPDATE_TIMEOUT"
    return "CVDUPDATE_EXIT_NONZERO"


def _daily_signature_header(path: Path) -> tuple[int, int] | None:
    """Read the official 512-byte CVD/CLD header, not the mutable file mtime."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as stream:
            raw = stream.read(512)
            if len(raw) != 512:
                return None
            header = raw.decode("ascii").strip("\x00 ")
        fields = header.split(":")
        if len(fields) != 9 or fields[0] != "ClamAV-VDB":
            return None
        version, built_at = int(fields[2]), int(fields[8])
        return (version, built_at) if version > 0 and built_at > 0 else None
    except (OSError, UnicodeError, ValueError):
        return None


def core_status(database_dir: Path, max_age_seconds: int = 172800) -> str:
    # Fixed categories only. No paths, user input, database contents or command output.
    if not any((database_dir / f"main.{ext}").is_file() for ext in ("cvd", "cld")):
        return "missing_main"
    paths = [p for p in (database_dir/"daily.cvd", database_dir/"daily.cld") if p.is_file()]
    if not paths:
        return "missing_daily"
    if len(paths) != 1:
        return "multiple_daily"
    header = _daily_signature_header(paths[0])
    if not header:
        return "invalid_daily"
    age = time.time() - header[1]
    if age < 0:
        return "future_daily"
    return "recent" if age < max_age_seconds else "expired_daily"


def _has_recent_core_signatures(database_dir: Path, max_age_seconds: int = 172800) -> bool:
    return core_status(database_dir, min(max_age_seconds, 172800)) == "recent"


OFFICIAL_DATABASES = ("main", "daily", "bytecode")


def _copy_official_database(source: Path, target: Path, part: str) -> None:
    db = source / f"{part}.cvd"
    if db.is_symlink() or not db.is_file():
        raise WorkerError("Missing official ClamAV database", "CLAMAV_DATABASE_MISSING")
    header = _daily_signature_header(db)
    if header is None:
        raise WorkerError("Invalid official ClamAV database", "CLAMAV_DATABASE_MISSING")
    names = (f"{part}-{header[0]}.cvd.sign", f"{part}.cvd.sign")
    sidecars = [source / name for name in names if (source / name).exists() or (source / name).is_symlink()]
    if not sidecars or any(path.is_symlink() or not path.is_file() for path in sidecars):
        raise WorkerError("Missing official ClamAV detached signature", "CLAMAV_DATABASE_MISSING")
    for path in (db, *sidecars):
        shutil.copyfile(path, target / path.name)


def _stage_verified_databases(source: Path, target: Path) -> None:
    sigtool = shutil.which("sigtool")
    if not sigtool or source.is_symlink() or not _has_recent_core_signatures(source):
        print("CVD stage unavailable", "sigtool" if not sigtool else "link" if source.is_symlink() else core_status(source), file=sys.stderr)
        raise WorkerError("No recent official ClamAV databases", "CLAMAV_DATABASE_MISSING")
    try:
        for part in OFFICIAL_DATABASES:
            try:
                _copy_official_database(source, target, part)
            except WorkerError as exc:
                reason = {"Missing official ClamAV database":"missing_cvd", "Invalid official ClamAV database":"invalid_cvd", "Missing official ClamAV detached signature":"missing_sidecar"}.get(str(exc), "copy_failed")
                print("CVD validation", part, reason, file=sys.stderr)
                raise
        if not _has_recent_core_signatures(target):
            raise WorkerError("Staged ClamAV databases are stale", "CLAMAV_DATABASE_MISSING")
        for part in OFFICIAL_DATABASES:
            result = _run_checked(
                [sigtool, "--fips-limits", "--info", str(target / f"{part}.cvd")], 90,
                "Official ClamAV verification failed", "CLAMAV_DATABASE_MISSING",
            )
            if result.returncode != 0 or "Verification OK" not in (result.stdout or ""):
                print("CVD validation", part, "sigtool_rejected", file=sys.stderr)
                raise WorkerError("Official ClamAV verification failed", "CLAMAV_DATABASE_MISSING")
            print("CVD verified", part, file=sys.stderr)
    except OSError as exc:
        raise WorkerError("Official ClamAV staging failed", "CLAMAV_DATABASE_MISSING") from exc


@contextmanager
def verified_scan_database(source: Path):
    """Only stage the verified official databases and their detached signatures."""
    with tempfile.TemporaryDirectory(prefix="nekronex-verified-cvd-", dir=source.parent) as temporary:
        target = Path(temporary)
        _stage_verified_databases(source, target)
        yield target


def _verified_system_signatures(database_dir: Path, system_dir: Path = Path("/var/lib/clamav")) -> Path | None:
    """Cold-cache recovery: stage only recent, strictly verified system CVD files."""
    if not _has_recent_core_signatures(system_dir):
        return None
    staged = Path(tempfile.mkdtemp(prefix="nekronex-clamav-system-", dir=database_dir.parent))
    accepted = False
    try:
        _stage_verified_databases(system_dir, staged)
        print("NEKRONEX using recent verified system CVD signatures; EICAR still required", file=sys.stderr)
        accepted = True
        return staged
    except PhaseTimeout:
        raise
    except (OSError, WorkerError):
        return None
    finally:
        if not accepted:
            shutil.rmtree(staged, ignore_errors=True)


def reconcile_cache(database_dir: Path, home: Path) -> None:
    """The CVD and cooldown caches have different save schedules. Trust the file
    for version selection, never for integrity. Never reset the CDN retry clock."""
    directory = home / ".cvdupdate"
    state_path = directory / "state.json"
    if directory.is_symlink() or state_path.is_symlink():
        raise WorkerError("Invalid cache", "CVDUPDATE_CONFIG_FAILED")
    if not state_path.exists():
        print("CVD state absent", file=sys.stderr)
        return
    try:
        if state_path.stat().st_size > 8_388_608:
            raise ValueError()
        state = json.loads(state_path.read_bytes())
        databases = state["dbs"]
        if set(databases) != {part + ".cvd" for part in OFFICIAL_DATABASES}:
            raise ValueError()
        dirty = False
        for part in OFFICIAL_DATABASES:
            name = part + ".cvd"
            fields = databases[name]
            version = fields["local version"]
            retry = fields["retry after"]
            if (type(version) is not int or not 0 <= version < 2**32
                    or type(retry) not in (float, int) or not 0 <= retry < 2**40
                    or fields["url"] != "https://database.clamav.net/" + name):
                raise ValueError()
            header = _daily_signature_header(database_dir / name)
            actual = header[0] if header else 0
            print(f"CVD state {part} saved={version} actual={actual} cooldown={int(retry > time.time())}", file=sys.stderr)
            if version != actual:
                # Invalidate only version-dependent validators. A stale IMS value
                # can yield 304 even when the archived CVD is an older revision.
                fields["local version"] = actual
                fields["last modified"] = 0
                fields["last checked"] = 0
                dirty = True
        if dirty:
            with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
                f.write(json.dumps(state, allow_nan=False).encode())
            os.replace(f.name, state_path)
    except (OSError, TypeError, KeyError, ValueError, OverflowError) as exc:
        raise WorkerError("Invalid updater state", "CVDUPDATE_CONFIG_FAILED") from exc


def _update_cvd_signatures(database_dir: Path, update_timeout: int = 900) -> None:
    cvd = shutil.which("cvd")
    if not cvd:
        raise WorkerError("Cisco Talos cvdupdate is not installed", "CVDUPDATE_NOT_INSTALLED")
    database_dir.mkdir(parents=True, exist_ok=True)

    if os.environ.get("GITHUB_ACTIONS") == "true" and database_dir.name == "nekronex-clamav-db" and database_dir.parent == Path(os.environ.get("RUNNER_TEMP", "")):
        reconcile_cache(database_dir, Path.home())
    configured = _run_checked(
        [cvd, "config", "set", "--dbdir", str(database_dir)],
        timeout=30,
        generic_error="CVD-Update configuration failed",
        error_code="CVDUPDATE_CONFIG_FAILED",
    )
    if configured.returncode != 0:
        raise WorkerError("ClamAV database configuration failed", "CVDUPDATE_CONFIG_FAILED")

    result = _run_checked(
        [cvd, "update"],
        timeout=update_timeout,
        generic_error="CVD-Update update timed out",
        error_code="CVDUPDATE_TIMEOUT",
    )
    if result.returncode != 0:
        failure_code = _signature_update_failure_code(result)
        print("CVD update failed", failure_code, file=sys.stderr)
        # A temporary CDN/DNS cooldown must not discard an already validated,
        # recent database. EICAR is still run after this function, so an unusable
        # cache cannot produce a CLEAN verdict.
        if _has_recent_core_signatures(database_dir):
            print(f"NEKRONEX CVD-Update deferred ({failure_code}); using recent cached signatures", file=sys.stderr)
        else:
            raise WorkerError("ClamAV signature update failed", failure_code)

    if not _has_recent_core_signatures(database_dir):
        raise WorkerError("ClamAV core signature database is missing, invalid or stale", "CLAMAV_DATABASE_MISSING")


@contextmanager
def checked_refresh(database_dir: Path, *, update_timeout: int | None = None):
    # Recovery is restricted to the SAME revision, before scanning begins.
    # Even on fallback, require full sigtool checks, freshness and EICAR.
    with tempfile.TemporaryDirectory(prefix="nx-snapshot-", dir=database_dir.parent) as tmp:
        previous = Path(tmp)
        marker = None
        if not database_dir.is_symlink() and _has_recent_core_signatures(database_dir):
            try:
                for name in OFFICIAL_DATABASES:
                    _copy_official_database(database_dir, previous, name)
                marker = tuple(_daily_signature_header(previous / f"{name}.cvd") for name in OFFICIAL_DATABASES)
            except PhaseTimeout:
                raise
            except (OSError, WorkerError):
                marker = None
        selected = update_signatures(database_dir) if update_timeout is None else update_signatures(database_dir, update_timeout=update_timeout)
        with ExitStack() as stack:
            try:
                trusted = stack.enter_context(verified_scan_database(selected))
            except PhaseTimeout:
                raise
            except WorkerError as error:
                after = tuple(_daily_signature_header(selected / f"{name}.cvd") for name in OFFICIAL_DATABASES)
                if error.code != "CLAMAV_DATABASE_MISSING" or not marker or after != marker or None in marker:
                    raise
                trusted = stack.enter_context(verified_scan_database(previous))
                print("CVD revalidated prior snapshot at same revisions", file=sys.stderr)
            yield trusted


def _diagnose(database_dir: Path, stage: str) -> None:
    # Report only public CVD metadata. Do not log paths, HTTP bodies or job references.
    status = core_status(database_dir)
    for name in OFFICIAL_DATABASES:
        db = database_dir / (name + ".cvd")
        header = _daily_signature_header(db)
        if not header:
            print(f"CVD {stage} {name} {status} absent_or_invalid", file=sys.stderr)
            continue
        revision, issued = header
        sig = any((database_dir / filename).is_file() for filename in
                  (f"{name}-{revision}.cvd.sign", f"{name}.cvd.sign"))
        print(f"CVD {stage} {name} {status} revision={revision} issued={issued} sidecar={int(sig)}", file=sys.stderr)


def update_signatures(database_dir: Path, *, update_timeout: int | None = None) -> Path:
    database_dir.mkdir(parents=True, exist_ok=True)
    if database_dir.is_symlink():
        raise WorkerError("Invalid cache location", "CLAMAV_DATABASE_MISSING")
    _diagnose(database_dir, "cache")
    try:
        if update_timeout is None:
            _update_cvd_signatures(database_dir)
        else:
            _update_cvd_signatures(database_dir, update_timeout)
        return database_dir
    except PhaseTimeout:
        raise
    except WorkerError as exc:
        # Only use a previously verified, genuinely current official database.
        # A download failure without such a database still fails closed.
        if exc.code == "CVDUPDATE_CONFIG_FAILED":
            raise
        if _has_recent_core_signatures(database_dir):
            print(f"NEKRONEX CVD-Update deferred ({exc.code}); using recent cached signatures", file=sys.stderr)
            return database_dir
        print("CVD update", exc.code, core_status(database_dir), file=sys.stderr)
        fallback = _verified_system_signatures(database_dir)
        if fallback is not None:
            return fallback
        raise
    finally:
        _diagnose(database_dir, "updated")


def read_clamav_versions(database_dir: Path) -> tuple[str, str]:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed", "CLAMAV_NOT_INSTALLED")
    result = _run_checked([clamscan, "--database", str(database_dir), "--version"], timeout=10, generic_error="ClamAV version check failed", error_code="CLAMAV_VERSION_FAILED")
    if result.returncode != 0:
        raise WorkerError("ClamAV version check failed", "CLAMAV_VERSION_FAILED")
    line = (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else ""
    if not line.startswith("ClamAV "):
        raise WorkerError("ClamAV returned an unexpected version string", "CLAMAV_VERSION_FAILED")
    version = line.removeprefix("ClamAV ").strip()
    engine = version.partition("/")[0]
    if not engine:
        raise WorkerError("ClamAV signature version is unavailable", "CLAMAV_VERSION_FAILED")
    daily = next((header for ext in ("cvd", "cld")
                  if (header := _daily_signature_header(database_dir / f"daily.{ext}")) is not None), None)
    if daily is None:
        raise WorkerError("ClamAV signature version is unavailable", "CLAMAV_VERSION_FAILED")
    return engine[:80], str(daily[0])


def confirmed_daily_time(database_dir: Path, signatures: str) -> int:
    headers = [_daily_signature_header(p) for p in (database_dir/'daily.cvd', database_dir/'daily.cld') if p.is_file()]
    if (len(headers) != 1 or not headers[0] or str(headers[0][0]) != signatures
            or not _has_recent_core_signatures(database_dir)
            or not 0 <= time.time() - headers[0][1] < 172800):
        raise WorkerError("Unconfirmed daily signatures", "CLAMAV_DATABASE_MISSING")
    return headers[0][1]


def run_eicar_self_test(database_dir: Path) -> None:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed", "CLAMAV_NOT_INSTALLED")
    payload = base64.b64decode(EICAR_B64, validate=True)
    with tempfile.NamedTemporaryFile(prefix="nekronex-clamav-selftest-", suffix=".txt", delete=False) as stream:
        path = Path(stream.name)
        stream.write(payload)
    try:
        result = _run_checked(
            [clamscan, "--database", str(database_dir), "--infected", "--no-summary", "--stdout", str(path)],
            timeout=90,
            generic_error="ClamAV self-test failed",
            error_code="EICAR_SELF_TEST_FAILED",
        )
        report = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 1 or "Eicar-Test-Signature FOUND" not in report:
            raise WorkerError("ClamAV EICAR self-test did not produce the expected signature", "EICAR_SELF_TEST_FAILED")
    finally:
        path.unlink(missing_ok=True)


def scan_file(path: Path, database_dir: Path) -> str:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed", "CLAMAV_NOT_INSTALLED")
    command = [
        clamscan,
        "--database", str(database_dir),
        "--infected", "--no-summary", "--stdout",
        "--max-filesize=200M", "--max-scansize=450M", "--max-files=55000",
        "--max-recursion=16", "--alert-encrypted=yes", "--scan-archive=yes",
        "--alert-exceeds-max=yes", "--max-scantime=420000",
        str(path),
    ]
    result = _run_checked(command, timeout=450, generic_error="ClamAV scan timed out or failed", error_code="CLAMAV_SCAN_TIMEOUT")
    report = (result.stdout or "") + "\n" + (result.stderr or "")
    # In ClamAV 1.5.5 an internal limit may otherwise return a successful scan.
    # This signal describes incomplete analysis, not malware.
    if "Heuristics.Limits.Exceeded" in report:
        code = "CLAMAV_SCAN_TIMEOUT" if "Heuristics.Limits.Exceeded.MaxScanTime" in report else "CLAMAV_SCAN_FAILED"
        raise WorkerError("ClamAV stopped before completing the scan", code)
    if result.returncode == 0 and not report.strip():
        return "clean"
    if result.returncode == 1 and any(line.rstrip().endswith(" FOUND") for line in report.splitlines()):
        return "infected"
    # Do not include raw ClamAV output or detected paths/signatures in logs.
    raise WorkerError("ClamAV could not complete the scan", "CLAMAV_SCAN_FAILED")


def post_result(endpoint: str, token: str, worker_ref: str, payload: dict[str, Any]) -> dict[str, Any]:
    body = {"action": "worker-result", "workerRef": worker_ref, **payload}
    status, response = _request_json(endpoint, token, body)
    if (status == 503 and response.get("accepted") is False
            and response.get("code") == "daily_unconfirmed"):
        raise WorkerError("Daily revision not confirmed by QA", "DAILY_UNCONFIRMED")
    if status != 200 or response.get("accepted") is not True:
        raise WorkerError("Supabase did not accept the scanner result", "RESULT_REJECTED")
    expected_status = {
        "clean": "published",
        "infected": "rejected",
        "rejected": "rejected",
        "error": "retryable",
    }.get(payload.get("verdict"))
    if expected_status is None or response.get("status") != expected_status:
        raise WorkerError("Supabase did not confirm the expected result state", "RESULT_REJECTED")
    if payload.get("verdict") == "clean":
        returned_size = response.get("sizeBytes")
        if (
            not isinstance(response.get("sha256"), str)
            or response["sha256"].lower() != payload.get("sha256")
            or type(returned_size) is not int
            or returned_size != payload.get("bytes")
            or type(response.get("signatureIssuedAt")) is not int
            or response["signatureIssuedAt"] <= 0
            or response["signatureIssuedAt"] != payload.get("signatureIssuedAt")
            or not isinstance(response.get("signatureVersion"), str)
            or not response["signatureVersion"].isdigit()
            or response["signatureVersion"] != payload.get("signatureVersion")
        ):
            raise WorkerError("Supabase did not confirm bytes and signature receipt", "RESULT_REJECTED")
        print("NEKRONEX scan receipt matched digest, bytes, revision and issue time")
    return response


def validate_worker_configuration(endpoint: str, token: str) -> None:
    parsed_endpoint = urlsplit(endpoint)
    if (parsed_endpoint.scheme != "https" or parsed_endpoint.hostname != "wfqqfhzwbkkmarselvhf.supabase.co"
            or parsed_endpoint.path != "/functions/v1/nekronex-event-asset"
            or parsed_endpoint.username or parsed_endpoint.password or parsed_endpoint.port
            or parsed_endpoint.query or parsed_endpoint.fragment or len(token) < 32):
        raise WorkerError("The private scanner endpoint configuration is missing", "CONFIG_INVALID")


def run_healthcheck() -> int:
    """Validate the cached ClamAV engine and signatures without a user JAR."""
    runner_temp = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    runner_temp.mkdir(parents=True, exist_ok=True)
    database_dir = runner_temp / "nekronex-clamav-db"
    stage = "signature_update"
    try:
        with checked_refresh(database_dir) as verified:
            stage = "engine_version"
            engine, signatures = read_clamav_versions(verified)
            confirmed_daily_time(verified, signatures)
            stage = "eicar_self_test"
            run_eicar_self_test(verified)
        print(f"NEKRONEX scanner health passed: engine={engine}; signatures={signatures}")
        return 0
    except Exception as exc:
        code = exc.code if isinstance(exc, WorkerError) else "UNEXPECTED_WORKER_ERROR"
        safe_stage = stage if stage in SAFE_ERROR_STAGES else "configuration"
        print(f"NEKRONEX scanner health failed: stage={safe_stage}; code={code}", file=sys.stderr)
        return 2


def run_worker(worker_ref: str, *, require_job_clock: bool = False) -> int:
    endpoint = os.environ.get("NEKRONEX_EVENT_FUNCTION_URL", "").strip()
    token = os.environ.get("NEKRONEX_EVENT_WORKER_TOKEN", "")
    validate_worker_configuration(endpoint, token)
    if not (len(worker_ref) == 36 and worker_ref.count("-") == 4 and all(ch in "0123456789abcdefABCDEF-" for ch in worker_ref)):
        raise WorkerError("The one-run worker reference is invalid")

    budget = WorkerBudget(require_job_clock)
    runner_temp = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    runner_temp.mkdir(parents=True, exist_ok=True)
    database_dir = runner_temp / "nekronex-clamav-db"

    def report_once(payload):
        with budget.phase(90, "RESULT_REJECTED", report=True):
            return post_result(endpoint, token, worker_ref, payload)

    with tempfile.TemporaryDirectory(prefix="nekronex-event-scan-", dir=runner_temp) as temporary:
        jar_path = Path(temporary) / "quarantined-event-asset.jar"
        result_payload: dict[str, Any] = {"verdict": "error"}
        stage = "download"
        try:
            with budget.phase(180, "DOWNLOAD_FAILED"):
                sha256, byte_count, loader, part_hashes = download_quarantine_asset(endpoint, token, worker_ref, jar_path)
            common = {
                "sha256": sha256,
                "bytes": byte_count,
                "loader": loader,
                "detectedMime": "application/java-archive",
                "parts": part_hashes,
            }
            stage = "jar_validation"
            try:
                with budget.phase(45, "JAR_REJECTED"):
                    validate_event_jar(str(jar_path), loader)
            except ScanRejected:
                result_payload = {**common, "verdict": "rejected"}
                stage = "result_report"
                accepted = report_once(result_payload)
                print(f"NEKRONEX scan completed: verdict={accepted['status']}")
                return 0

            stage = "signature_update"
            with ExitStack() as resources:
                # Share 450 seconds across update, fallback, and detached verification.
                with budget.phase(450, "CVDUPDATE_TIMEOUT"):
                    verified = resources.enter_context(checked_refresh(database_dir, update_timeout=270))
                with budget.phase(75, "EICAR_SELF_TEST_FAILED"):
                    stage = "engine_version"
                    engine, signatures = read_clamav_versions(verified)
                    issued = confirmed_daily_time(verified, signatures)
                    stage = "eicar_self_test"
                    run_eicar_self_test(verified)
                    print(f"NEKRONEX EICAR passed engine={engine} signatures={signatures} issued={issued}", file=sys.stderr)
                stage = "virus_scan"
                with budget.phase(450, "CLAMAV_SCAN_TIMEOUT"):
                    verdict = scan_file(jar_path, verified)
                    if confirmed_daily_time(verified, signatures) != issued:
                        raise WorkerError("Database changed", "CLAMAV_DATABASE_MISSING")
            result_payload = {
                **common,
                "verdict": verdict,
                "engineVersion": engine,
                "signatureVersion": signatures,
                "signatureIssuedAt": issued,
            }
            stage = "result_report"
            accepted = report_once(result_payload)
            print(f"NEKRONEX scan completed: verdict={accepted['status']}")
            return 0
        except Exception as exc:
            # Report only a fixed stage/code pair; never send raw exceptions,
            # paths, JAR names, URLs, worker references or subprocess output.
            code = exc.code if isinstance(exc, WorkerError) else "UNEXPECTED_WORKER_ERROR"
            safe_stage = stage if stage in SAFE_ERROR_STAGES else "result_report"
            if stage != "result_report":
                try:
                    report_once({
                        "verdict": "error",
                        "errorStage": safe_stage,
                        "errorCode": code,
                    })
                except Exception:
                    pass
            print(f"NEKRONEX scan failed: stage={safe_stage}; code={code}", file=sys.stderr)
            return 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one private NEKRONEX Event Studio JAR scan")
    parser.add_argument("--asset-ref")
    parser.add_argument("--healthcheck", action="store_true", help="Validate ClamAV signatures and EICAR without downloading a JAR")
    args = parser.parse_args()
    if args.healthcheck:
        return run_healthcheck()
    if not args.asset_ref:
        parser.error("--asset-ref is required unless --healthcheck is selected")
    try:
        return run_worker(args.asset_ref, require_job_clock=True)
    except WorkerError as exc:
        print(f"NEKRONEX scan failed: stage=configuration; code={exc.code}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

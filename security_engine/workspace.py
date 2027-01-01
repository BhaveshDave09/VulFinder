"""Disposable isolated scan workspace and secret-stripped subprocess runner."""

from __future__ import annotations

import contextlib
import os
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

# Explicit allowlist of safe environment variables passed to scanner binaries.
# Application secrets (SECRET_KEY, DATABASE_URL, GITHUB_APP_PRIVATE_KEY*, LLM_API_KEY,
# REDIS_URL) are NEVER inherited by scanner subprocesses.
SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "LANG",
        "LC_ALL",
        "NO_COLOR",
    }
)


def build_sanitized_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal environment dictionary free of VulFinder application secrets."""
    env: dict[str, str] = {}
    for key in SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["NO_COLOR"] = "1"
    if extra:
        env.update(extra)
    return env


def _force_remove_readonly(func: object, path: str, _exc: object) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        if callable(func):
            func(path)
    except OSError:
        pass


class DisposableWorkspace:
    """Ephemeral isolated workspace cleaned up unconditionally on exit."""

    def __init__(self, prefix: str = "vulfinder-scan-") -> None:
        self._prefix = prefix
        self._root: Path | None = None
        self.source_dir: Path | None = None
        self.output_dir: Path | None = None

    def __enter__(self) -> DisposableWorkspace:
        root = Path(tempfile.mkdtemp(prefix=self._prefix))
        self._root = root
        self.source_dir = root / "source"
        self.output_dir = root / "output"
        self.source_dir.mkdir(parents=True, exist_ok=True)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        return self

    def stage_source_tree(self, origin: Path, *, read_only: bool = True) -> Path:
        """Copy source tree safely into disposable workspace, rejecting symlinks."""
        if self.source_dir is None:
            raise RuntimeError("Workspace must be entered before staging files.")
        origin_resolved = origin.resolve()
        for current_root, dirs, files in os.walk(origin_resolved, followlinks=False):
            current_path = Path(current_root)
            rel_dir = current_path.relative_to(origin_resolved)
            target_dir = self.source_dir / rel_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            # Prune symlinked directories to prevent escaping source root.
            dirs[:] = [d for d in dirs if not (current_path / d).is_symlink()]
            for filename in files:
                src_file = current_path / filename
                if src_file.is_symlink():
                    continue
                dst_file = target_dir / filename
                shutil.copy2(src_file, dst_file)
                if read_only:
                    with contextlib.suppress(OSError):
                        os.chmod(dst_file, stat.S_IREAD)
        return self.source_dir

    def __exit__(self, _exc_type: object, _exc_val: object, _exc_tb: object) -> None:
        if self._root is not None and self._root.exists():
            shutil.rmtree(self._root, onerror=_force_remove_readonly)
        self._root = None
        self.source_dir = None
        self.output_dir = None


@dataclass(frozen=True)
class CommandResult:
    exit_code: int
    stdout: bytes
    stderr: bytes
    duration_ms: int
    timed_out: bool = False
    not_found: bool = False


class SubprocessRunner(Protocol):
    """Protocol for executing controlled argv lists (never shell=True)."""

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        timeout_seconds: int,
        env: dict[str, str],
    ) -> CommandResult: ...


class SafeSubprocessRunner:
    """Default runner enforcing `shell=False`, explicit env, and hard timeouts."""

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        timeout_seconds: int,
        env: dict[str, str],
    ) -> CommandResult:
        if not argv:
            raise ValueError("argv must be a non-empty sequence.")
        start = time.perf_counter()
        try:
            proc = subprocess.run(
                list(argv),
                cwd=str(cwd),
                env=env,
                shell=False,
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                duration_ms=duration_ms,
            )
        except FileNotFoundError:
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=-1,
                stdout=b"",
                stderr=f"Executable not found: {argv[0]}".encode(),
                duration_ms=duration_ms,
                not_found=True,
            )
        except subprocess.TimeoutExpired as exc:
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=-1,
                stdout=exc.stdout if isinstance(exc.stdout, bytes) else b"",
                stderr=exc.stderr if isinstance(exc.stderr, bytes) else b"timeout",
                duration_ms=duration_ms,
                timed_out=True,
            )

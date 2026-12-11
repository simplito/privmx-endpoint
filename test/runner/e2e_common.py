from __future__ import annotations

import datetime
import os
import shlex
import subprocess
import threading
from pathlib import Path
from typing import Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
TEST_DIR = SCRIPT_DIR.parent
REPO_ROOT = TEST_DIR.parent
LOG_DIR = SCRIPT_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)
# run_tests.sh sets this so the unit and e2e phases of one run share a single log file.
LOG_FILE_ENV_VAR = "PRIVMX_TEST_LOG_FILE"
# run_tests.sh parks the conan runtime library path here instead of LD_LIBRARY_PATH.
RUNTIME_LIBRARY_PATH_ENV_VAR = "PRIVMX_RUNTIME_LD_LIBRARY_PATH"

MAX_WORKERS = 4
TIMEOUT_PER_TEST = 300
RETRY_COUNT = 1
DEFAULT_BRIDGE_DOCKER_IMAGE = "hub.simplito.com/privmx/privmx-bridge:dev"
# Overridable so a run can live beside other stacks on the same docker host.
MONGO_PORT = int(os.environ.get("PRIVMX_E2E_MONGO_PORT", "27017"))
MONGO_HOST_IN_NETWORK = os.environ.get("PRIVMX_E2E_MONGO_HOST", "test_mongodb")
DOCKER_NETWORK = os.environ.get("PRIVMX_E2E_NETWORK", "endpoint_e2e_testing_network")
BRIDGE_BASE_PORT = int(os.environ.get("PRIVMX_E2E_BRIDGE_PORT", "3001"))
NAME_PREFIX = os.environ.get("PRIVMX_E2E_NAME_PREFIX", "privmx_e2e")

timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def resolve_log_file() -> Path:
    configured = os.environ.get(LOG_FILE_ENV_VAR)
    if not configured:
        return LOG_DIR / f"{timestamp}.log"
    log_file = Path(configured).expanduser().resolve()
    log_file.parent.mkdir(parents=True, exist_ok=True)
    return log_file


LOG_FILE = resolve_log_file()

_log_lock = threading.Lock()


def log(msg: str) -> None:
    with _log_lock:
        with open(LOG_FILE, "a", encoding="utf-8") as file_handle:
            file_handle.write(msg + "\n")


def clock_now() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]


def format_elapsed(seconds: float) -> str:
    total_seconds = int(seconds)
    return f"{total_seconds // 3600:02d}:{total_seconds % 3600 // 60:02d}:{total_seconds % 60:02d}"


def decode_output(data: bytes | str) -> str:
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def format_command(cmd: Sequence[str]) -> str:
    return shlex.join(str(part) for part in cmd)


def spawn_env(runtime_libs: bool) -> dict[str, str]:
    # The test binaries need the conan libraries that run_tests.sh kept out of this process, so that
    # python itself could keep linking the system OpenSSL. System tools must not see them either.
    env = os.environ.copy()
    runtime_library_path = env.pop(RUNTIME_LIBRARY_PATH_ENV_VAR, "")
    if runtime_libs and runtime_library_path:
        env["LD_LIBRARY_PATH"] = runtime_library_path
    elif not runtime_libs:
        env.pop("LD_LIBRARY_PATH", None)
    return env


def run_command(
    cmd: Sequence[str],
    timeout: int | None = None,
    runtime_libs: bool = False,
) -> tuple[int, bytes, bytes]:
    command = [str(part) for part in cmd]
    log(f"$ {format_command(command)}")
    try:
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=spawn_env(runtime_libs),
        )
    except OSError as exc:
        return 127, b"", str(exc).encode("utf-8", errors="replace")

    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, stdout, stderr
    except subprocess.TimeoutExpired:
        proc.kill()
        return -1, b"", b"TIMEOUT"


def require_command_success(
    cmd: Sequence[str],
    timeout: int | None = None,
    action: str | None = None,
) -> tuple[bytes, bytes]:
    rc, out, err = run_command(cmd, timeout=timeout)
    if rc != 0:
        message = decode_output(err).strip() or decode_output(out).strip() or "unknown error"
        action_name = action or format_command(cmd)
        raise RuntimeError(f"{action_name} failed with exit {rc}: {message}")
    return out, err

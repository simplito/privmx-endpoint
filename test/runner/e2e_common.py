from __future__ import annotations

import datetime
import os
import shlex
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
TEST_DIR = SCRIPT_DIR.parent
REPO_ROOT = TEST_DIR.parent
LOG_DIR = SCRIPT_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)
# run_tests.sh sets this so the unit and e2e phases of one run share a single log file.
LOG_FILE_ENV_VAR = "PRIVMX_TEST_LOG_FILE"
# run_tests.sh parks the conan runtime library path here instead of LD_LIBRARY_PATH.
RUNTIME_LIBRARY_PATH_ENV_VAR = "PRIVMX_RUNTIME_LD_LIBRARY_PATH"

DEFAULT_MAX_WORKERS = 4
DEFAULT_TIMEOUT_PER_TEST = 300
DEFAULT_RETRY_COUNT = 1
DEFAULT_BRIDGE_DOCKER_IMAGE = "hub.simplito.com/privmx/privmx-bridge:dev"
# A bridge stopped to be snapshotted still gets SIGTERM, but it has nothing long to finish.
STOP_GRACE_SECONDS = 1
# The docker coordinates a run needs when it lives beside other stacks on the same host.
DEFAULT_MONGO_PORT = 27017
DEFAULT_MONGO_HOST_IN_NETWORK = "test_mongodb"
DEFAULT_DOCKER_NETWORK = "endpoint_e2e_testing_network"
DEFAULT_BRIDGE_BASE_PORT = 3001
DEFAULT_NAME_PREFIX = "privmx_e2e"


@dataclass(frozen=True)
class Config:
    """Every setting of a run, resolved once by e2e_runner as flag > PRIVMX_E2E_* variable > default.

    Read it as e2e_common.CONFIG; nothing but e2e_runner reads the environment or calls set_config.
    The defaults here are what a direct importer of e2e_bridge gets when no runner ran.
    """

    max_workers: int = DEFAULT_MAX_WORKERS
    timeout_per_test: int = DEFAULT_TIMEOUT_PER_TEST
    retry_count: int = DEFAULT_RETRY_COUNT
    bridge_docker_image: str = DEFAULT_BRIDGE_DOCKER_IMAGE
    mongo_port: int = DEFAULT_MONGO_PORT
    mongo_host_in_network: str = DEFAULT_MONGO_HOST_IN_NETWORK
    docker_network: str = DEFAULT_DOCKER_NETWORK
    bridge_base_port: int = DEFAULT_BRIDGE_BASE_PORT
    name_prefix: str = DEFAULT_NAME_PREFIX


CONFIG = Config()


def set_config(config: Config) -> None:
    global CONFIG
    CONFIG = config


def env_default(variable: str, fallback: Any) -> Any:
    # The fallback's type says how the variable is read; a None fallback keeps the raw string.
    raw = os.environ.get(variable)
    if not raw:
        return fallback
    return raw if fallback is None else type(fallback)(raw)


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

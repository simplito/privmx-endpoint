from __future__ import annotations

import fnmatch
import queue
import re
import time
from pathlib import Path
from typing import Sequence

import e2e_common
from e2e_bridge import (
    BridgeInfo,
    Dataset,
    MongoUnavailable,
    create_bridge_docker,
    destroy_bridge_docker,
)

TEST_CMAKE_FILE = e2e_common.TEST_DIR / "CMakeLists.txt"


def normalize_gtest_entry(entry: str) -> str:
    return entry.split(" #", 1)[0].strip()


def list_tests(test_file_path: str, passthrough_args: Sequence[str]) -> list[str]:
    return_code, out, err = e2e_common.run_command(
        [test_file_path, "--gtest_list_tests", *passthrough_args], runtime_libs=True
    )
    if return_code != 0:
        print(f"Failed to load tests list for {test_file_path}")
        print("Received error:")
        print(e2e_common.decode_output(err))
        raise SystemExit(1)

    tests: list[str] = []
    suite = ""
    for raw_line in e2e_common.decode_output(out).splitlines():
        if not raw_line.strip():
            continue
        if not raw_line.startswith("  "):
            suite = normalize_gtest_entry(raw_line)
        else:
            tests.append(f"{suite}{normalize_gtest_entry(raw_line)}")
    return tests


class BridgePool:
    """One long-lived Bridge per worker slot, nothing reset between tests.

    Every test runs with --own_context, so its fixture builds the dataset it reads in Contexts of its own
    (test/fixtures/OwnDataset.hpp) and never sees another test's data. Only a failed test's Bridge is replaced,
    since the test may have left it in any state.
    """

    def __init__(self, size: int, dataset: Dataset, docker_image: str) -> None:
        self.dataset = dataset
        self.docker_image = docker_image
        self.free: queue.SimpleQueue[int] = queue.SimpleQueue()
        for index in range(size):
            self.free.put(index)
        self.bridges: dict[int, BridgeInfo] = {}

    def acquire(self, index: int) -> BridgeInfo:
        if index in self.bridges:
            return self.bridges.pop(index)
        return create_bridge_docker(index, self.docker_image, self.dataset)

    def release(self, index: int, bridge_info: BridgeInfo, healthy: bool) -> None:
        if healthy:
            self.bridges[index] = bridge_info
        else:
            destroy_bridge_docker(bridge_info)

    def close(self) -> None:
        for bridge_info in self.bridges.values():
            destroy_bridge_docker(bridge_info)
        self.bridges.clear()


def execute_test(
    test_file_path: str,
    test_name: str,
    init_file_path: str,
    bridge_info: BridgeInfo,
    passthrough_args: Sequence[str],
) -> tuple[bool, int, bytes, bytes]:
    command = [
        test_file_path,
        "-i",
        init_file_path,
        "-b",
        f"localhost:{bridge_info.host_port}",
        "--own_context",
        *passthrough_args,
        f"--gtest_filter={test_name}",
    ]
    rc, out, err = e2e_common.run_command(command, timeout=e2e_common.CONFIG.timeout_per_test, runtime_libs=True)
    e2e_common.log("=" * 80)
    e2e_common.log(e2e_common.decode_output(out))
    e2e_common.log(e2e_common.decode_output(err))
    return rc == 0, rc, out, err


def run_single_test(
    pool: BridgePool,
    test_file_path: str,
    test_name: str,
    init_file_path: str,
    passthrough_args: Sequence[str],
    docker_image: str = e2e_common.DEFAULT_BRIDGE_DOCKER_IMAGE,
) -> tuple[str, bool, int, bytes | str, bytes | str]:
    last_result: tuple[str, bool, int, bytes | str, bytes | str] = (test_name, False, -1, b"", b"")
    started_at = time.time()
    started_clock = e2e_common.clock_now()
    e2e_common.log(f"[START] {test_name} at {started_clock}")
    index = pool.free.get()

    try:
        for attempt in range(1, e2e_common.CONFIG.retry_count + 2):
            bridge_info: BridgeInfo | None = None
            success = False
            try:
                setup_started_at = time.time()
                bridge_info = pool.acquire(index)
                e2e_common.log(f"[SETUP] {test_name} (attempt {attempt}) took {time.time() - setup_started_at:.2f}s")

                print(f"Running: {test_name}")
                execution_started_at = time.time()
                success, rc, out, err = execute_test(
                    test_file_path,
                    test_name,
                    init_file_path,
                    bridge_info,
                    passthrough_args,
                )
                e2e_common.log(f"[TEST] {test_name} (attempt {attempt}) took {time.time() - execution_started_at:.2f}s")
                last_result = (test_name, success, rc, out, err)
                if success:
                    return last_result
            except MongoUnavailable:
                raise
            except Exception as exc:
                e2e_common.log(f"[ERROR] {test_name}: {exc}")
                last_result = (test_name, False, -1, b"", str(exc))
            finally:
                if bridge_info is not None:
                    pool.release(index, bridge_info, success)

        return last_result
    finally:
        pool.free.put(index)
        e2e_common.log(
            f"[STOP] {test_name} | start={started_clock} stop={e2e_common.clock_now()} "
            f"total={time.time() - started_at:.2f}s"
        )


def print_result(test_name: str, success: bool, rc: int, out: bytes | str, err: bytes | str) -> None:
    if success:
        print(f"Success - {test_name}")
        e2e_common.log(f"[RESULT] PASSED {test_name}")
        return

    e2e_common.log(f"[RESULT] FAILED {test_name} (exit={rc})")
    print(f"Failed  - {test_name} (exit={rc})")
    print("----- STDOUT -----")
    print(e2e_common.decode_output(out))
    print("----- STDERR -----")
    print(e2e_common.decode_output(err))
    print("------------------")


def configured_test_binary_names() -> set[str]:
    if not TEST_CMAKE_FILE.exists():
        return set()

    cmake_contents = TEST_CMAKE_FILE.read_text(encoding="utf-8")
    return set(re.findall(r"add_executable\((test_e2e_[^\s\)]+)", cmake_contents))


def extract_positive_gtest_patterns(selected_filter: str | None) -> list[str]:
    if not selected_filter:
        return []

    positive_part, _, _ = selected_filter.partition("-")
    patterns = [pattern for pattern in positive_part.split(":") if pattern]
    return patterns or ["*"]


def suite_pattern_from_gtest_pattern(pattern: str) -> str | None:
    suite_pattern = pattern.split(".", 1)[0]
    if not suite_pattern or suite_pattern == "*":
        return None
    return suite_pattern


def select_test_files_for_filter(test_files: list[Path], selected_filter: str | None) -> list[Path]:
    positive_patterns = extract_positive_gtest_patterns(selected_filter)
    if not positive_patterns:
        return test_files

    suite_patterns: list[str] = []
    for pattern in positive_patterns:
        suite_pattern = suite_pattern_from_gtest_pattern(pattern)
        if suite_pattern is None:
            return test_files
        suite_patterns.append(suite_pattern)

    filtered_files = [
        path
        for path in test_files
        if any(fnmatch.fnmatch(path.name, f"test_e2e_{suite_pattern}") for suite_pattern in suite_patterns)
    ]
    return filtered_files or test_files


def discover_test_files(test_dir: Path, selected_filter: str | None) -> list[Path]:
    test_files = sorted(
        path for path in test_dir.iterdir() if path.is_file() and path.name.startswith("test_e2e_")
    )

    configured_names = configured_test_binary_names()
    if configured_names:
        stale_files = [path.name for path in test_files if path.name not in configured_names]
        if stale_files:
            e2e_common.log(f"Skipping stale e2e binaries not defined in CMake: {', '.join(stale_files)}")

        configured_files = [path for path in test_files if path.name in configured_names]
        if configured_files:
            test_files = configured_files

    return select_test_files_for_filter(test_files, selected_filter)


def build_list_passthrough_args(selected_filter: str | None) -> list[str]:
    if selected_filter is None:
        return []
    return [f"--gtest_filter={selected_filter}"]

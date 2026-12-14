from __future__ import annotations

import argparse
import importlib.util
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Sequence

import e2e_common
from e2e_bridge import (
    check_backend_ready,
    create_bridge_docker,
    destroy_bridge_docker,
    discard_dataset,
    MongoUnavailable,
    load_runtime_dependencies,
    prepare_dataset,
)
from e2e_tests import (
    BridgePool,
    build_list_passthrough_args,
    discover_test_files,
    list_tests,
    print_result,
    run_single_test,
)

REQUIRED_MODULES = ("requests", "pymongo")
MANAGED_VENV_DIR = e2e_common.SCRIPT_DIR / ".venv"
REQUIREMENTS_FILE = e2e_common.SCRIPT_DIR / "requirements.txt"
DEFAULT_TESTS_DIR = "build"
DEFAULT_DATASET_DIR = "test/env/datasets/Dataset"


def managed_python_path() -> Path:
    if os.name == "nt":
        return MANAGED_VENV_DIR / "Scripts" / "python.exe"
    return MANAGED_VENV_DIR / "bin" / "python"


def is_running_in_managed_venv() -> bool:
    try:
        return Path(sys.prefix).resolve() == MANAGED_VENV_DIR.resolve()
    except OSError:
        return False


def find_missing_modules() -> list[str]:
    return [module_name for module_name in REQUIRED_MODULES if importlib.util.find_spec(module_name) is None]


def bootstrap_python_environment() -> Path:
    if not REQUIREMENTS_FILE.exists():
        raise SystemExit(f"Missing Python requirements file: {REQUIREMENTS_FILE}")

    if not MANAGED_VENV_DIR.exists():
        print(f"Creating Python virtual environment in {MANAGED_VENV_DIR}")
        subprocess.check_call([sys.executable, "-m", "venv", str(MANAGED_VENV_DIR)])

    managed_python = managed_python_path()
    print(f"Installing Python dependencies from {REQUIREMENTS_FILE}")
    subprocess.check_call([str(managed_python), "-m", "pip", "install", "-r", str(REQUIREMENTS_FILE)])
    return managed_python


def reexec_with_managed_python(argv: Sequence[str], managed_python: Path) -> None:
    env = os.environ.copy()
    env["PRIVMX_E2E_SETUP_DONE"] = "1"
    os.execve(
        str(managed_python),
        [str(managed_python), str(e2e_common.SCRIPT_DIR / "e2e_runner.py"), *argv],
        env,
    )


def ensure_python_environment(argv: Sequence[str], force_setup: bool, has_test_targets: bool) -> None:
    setup_done = os.environ.get("PRIVMX_E2E_SETUP_DONE") == "1"
    missing_modules = find_missing_modules()

    if (force_setup and not setup_done) or missing_modules:
        managed_python = bootstrap_python_environment()
        if not is_running_in_managed_venv():
            print(f"Re-running e2e runner with {managed_python}")
            reexec_with_managed_python(argv, managed_python)

        missing_after_setup = find_missing_modules()
        if missing_after_setup:
            missing_list = ", ".join(missing_after_setup)
            raise SystemExit(f"Python environment is still missing required modules: {missing_list}")

    if force_setup and not has_test_targets:
        print(f"Python environment is ready: {managed_python_path()}")
        raise SystemExit(0)


def candidate_input_paths(path_arg: str) -> list[Path]:
    path = Path(path_arg).expanduser()
    if path.is_absolute():
        return [path.resolve()]

    candidates: list[Path] = []
    seen: set[Path] = set()
    for base_dir in (Path.cwd(), e2e_common.SCRIPT_DIR, e2e_common.TEST_DIR, e2e_common.REPO_ROOT):
        candidate = (base_dir / path).resolve()
        if candidate not in seen:
            seen.add(candidate)
            candidates.append(candidate)
    return candidates


def resolve_input_path(path_arg: str) -> str:
    candidates = candidate_input_paths(path_arg)
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return str(candidates[0])


def contains_e2e_binaries(path: Path) -> bool:
    if not path.is_dir():
        return False
    return any(child.is_file() and child.name.startswith("test_e2e_") for child in path.iterdir())


def resolve_tests_dir_path(path_arg: str) -> str:
    resolved_path = Path(resolve_input_path(path_arg))
    if contains_e2e_binaries(resolved_path):
        return str(resolved_path)

    nested_test_dir = resolved_path / "test"
    if contains_e2e_binaries(nested_test_dir):
        return str(nested_test_dir.resolve())

    return str(resolved_path)


def validate_passthrough_args(parser: argparse.ArgumentParser, passthrough_args: Sequence[str]) -> None:
    forbidden_prefixes = (
        "--ini_file_path=",
        "--bridge_url=",
    )
    forbidden_args = {
        "-i",
        "--ini_file_path",
        "-b",
        "--bridge_url",
        "--gtest_list_tests",
    }
    for arg in passthrough_args:
        if arg in forbidden_args or any(arg.startswith(prefix) for prefix in forbidden_prefixes):
            parser.error(
                f"argument '{arg}' is managed by e2e_runner and cannot be forwarded to the test executables"
            )


def extract_gtest_filter(passthrough_args: Sequence[str]) -> tuple[str | None, list[str]]:
    filter_value: str | None = None
    forwarded_args: list[str] = []
    waiting_for_filter_value = False

    for arg in passthrough_args:
        if waiting_for_filter_value:
            filter_value = arg
            waiting_for_filter_value = False
            continue
        if arg == "--gtest_filter":
            waiting_for_filter_value = True
            continue
        if arg.startswith("--gtest_filter="):
            filter_value = arg.split("=", 1)[1]
            continue
        forwarded_args.append(arg)

    if waiting_for_filter_value:
        raise ValueError("Missing value for --gtest_filter")

    return filter_value, forwarded_args


def parse_cli_args(argv: Sequence[str]) -> tuple[argparse.Namespace, str | None, list[str]]:
    parser = argparse.ArgumentParser(
        description="Run privmx endpoint e2e GTest binaries with managed Docker fixtures.",
        epilog=(
            "Every setting above is also readable from a PRIVMX_E2E_<SETTING> variable\n"
            "(--max-workers from PRIVMX_E2E_MAX_WORKERS, and so on); the flag wins over it.\n"
            "\n"
            "Examples:\n"
            "  python3 test/runner/e2e_runner.py --setup-python\n"
            "  python3 test/runner/e2e_runner.py\n"
            "  python3 test/runner/e2e_runner.py --tests-dir build --dataset-dir test/env/datasets/Dataset --gtest_filter=CoreTest.*\n"
            "  python3 test/runner/e2e_runner.py --tests-dir build --dataset-dir test/env/datasets/Dataset -- --gtest_repeat=2\n"
            "  python3 test/runner/e2e_runner.py --start-bridge --dataset-dir test/env/datasets/Dataset"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--setup-python",
        action="store_true",
        help="Create/update test/runner/.venv and install Python dependencies before running tests.",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=e2e_common.env_default("PRIVMX_E2E_MAX_WORKERS", e2e_common.DEFAULT_MAX_WORKERS),
        metavar="N",
        help=f"Maximum number of tests to run in parallel (default: {e2e_common.DEFAULT_MAX_WORKERS}).",
    )
    parser.add_argument(
        "--timeout-per-test",
        type=int,
        default=e2e_common.env_default("PRIVMX_E2E_TIMEOUT_PER_TEST", e2e_common.DEFAULT_TIMEOUT_PER_TEST),
        metavar="SECONDS",
        help=f"Timeout for a single test (default: {e2e_common.DEFAULT_TIMEOUT_PER_TEST}).",
    )
    parser.add_argument(
        "--retry-count",
        type=int,
        default=e2e_common.env_default("PRIVMX_E2E_RETRY_COUNT", e2e_common.DEFAULT_RETRY_COUNT),
        metavar="N",
        help=f"Retries of a failed test, each on a fresh bridge (default: {e2e_common.DEFAULT_RETRY_COUNT}).",
    )
    parser.add_argument(
        "--tests-dir",
        default=e2e_common.env_default("PRIVMX_E2E_TESTS_DIR", None),
        help=f"Directory containing the e2e test binaries (default: {DEFAULT_TESTS_DIR}).",
    )
    parser.add_argument(
        "--dataset-dir",
        default=e2e_common.env_default("PRIVMX_E2E_DATASET_DIR", None),
        help=f"Dataset directory used to seed the bridge (default: {DEFAULT_DATASET_DIR}).",
    )
    parser.add_argument(
        "--start-bridge",
        action="store_true",
        help=(
            "Start a single bridge container with --dataset-dir loaded and leave it running "
            "for manual testing (e.g. against tools in __DEBUG/). Blocks until interrupted with "
            "Ctrl+C, then tears the container and its database down. No tests are run."
        ),
    )
    parser.add_argument(
        "--index",
        type=int,
        default=0,
        metavar="N",
        help="Worker index for --start-bridge; controls container name and host port (--bridge-port + N). Default: 0.",
    )
    parser.add_argument(
        "--docker-image",
        default=e2e_common.env_default("PRIVMX_E2E_DOCKER_IMAGE", e2e_common.DEFAULT_BRIDGE_DOCKER_IMAGE),
        help=f"Bridge docker image for the workers and --start-bridge (default: {e2e_common.DEFAULT_BRIDGE_DOCKER_IMAGE}).",
    )

    docker_host = parser.add_argument_group(
        "docker host",
        "Where the fixtures live, so a run can sit beside other stacks on the same docker host.",
    )
    docker_host.add_argument(
        "--mongo-port",
        type=int,
        default=e2e_common.env_default("PRIVMX_E2E_MONGO_PORT", e2e_common.DEFAULT_MONGO_PORT),
        metavar="PORT",
        help=f"Host port of MongoDB (default: {e2e_common.DEFAULT_MONGO_PORT}).",
    )
    docker_host.add_argument(
        "--mongo-host",
        default=e2e_common.env_default("PRIVMX_E2E_MONGO_HOST", e2e_common.DEFAULT_MONGO_HOST_IN_NETWORK),
        metavar="NAME",
        help=f"MongoDB's name inside the docker network (default: {e2e_common.DEFAULT_MONGO_HOST_IN_NETWORK}).",
    )
    docker_host.add_argument(
        "--network",
        default=e2e_common.env_default("PRIVMX_E2E_NETWORK", e2e_common.DEFAULT_DOCKER_NETWORK),
        metavar="NAME",
        help=f"Docker network the bridges join (default: {e2e_common.DEFAULT_DOCKER_NETWORK}).",
    )
    docker_host.add_argument(
        "--bridge-port",
        type=int,
        default=e2e_common.env_default("PRIVMX_E2E_BRIDGE_PORT", e2e_common.DEFAULT_BRIDGE_BASE_PORT),
        metavar="PORT",
        help=f"Host port of the first bridge, worker N takes PORT + N (default: {e2e_common.DEFAULT_BRIDGE_BASE_PORT}).",
    )
    docker_host.add_argument(
        "--name-prefix",
        default=e2e_common.env_default("PRIVMX_E2E_NAME_PREFIX", e2e_common.DEFAULT_NAME_PREFIX),
        metavar="PREFIX",
        help=f"Prefix of the container and database names (default: {e2e_common.DEFAULT_NAME_PREFIX}).",
    )

    args, passthrough_args = parser.parse_known_args(argv)
    passthrough_args = [arg for arg in passthrough_args if arg != "--"]

    validate_passthrough_args(parser, passthrough_args)
    try:
        gtest_filter, forwarded_args = extract_gtest_filter(passthrough_args)
    except ValueError as exc:
        parser.error(str(exc))

    return args, gtest_filter, forwarded_args


def build_config(args: argparse.Namespace) -> e2e_common.Config:
    return e2e_common.Config(
        max_workers=args.max_workers,
        timeout_per_test=args.timeout_per_test,
        retry_count=args.retry_count,
        bridge_docker_image=args.docker_image,
        mongo_port=args.mongo_port,
        mongo_host_in_network=args.mongo_host,
        docker_network=args.network,
        bridge_base_port=args.bridge_port,
        name_prefix=args.name_prefix,
    )


def validate_input_paths(test_dir_path: str, init_file_path: str, dataset_dir_path: str) -> None:
    missing_paths = [
        path
        for path in (test_dir_path, init_file_path, dataset_dir_path)
        if not Path(path).exists()
    ]
    if missing_paths:
        formatted = "\n".join(missing_paths)
        raise SystemExit(f"Required path does not exist:\n{formatted}")


def resolve_dataset_ini_path(dataset_dir_path: str) -> str:
    ini_path = Path(dataset_dir_path) / "ServerData.ini"
    if not ini_path.exists():
        raise SystemExit(
            f"ServerData.ini not found in dataset directory: {dataset_dir_path}\n"
            "Datasets are not stored in the repository; generate the default one with\n"
            "./scripts/generate_test_dataset.sh, or another with ./scripts/dataset.sh <name>."
        )
    return str(ini_path)


def run_standalone_bridge(index: int, docker_image: str, dataset_dir_path: str) -> int:
    try:
        check_backend_ready()
    except RuntimeError as exc:
        print(f"Backend not ready: {exc}")
        return 1

    ini_file_path = resolve_dataset_ini_path(dataset_dir_path)

    print(f"Starting bridge (index={index}, image={docker_image}) with dataset {dataset_dir_path} ...")
    dataset = prepare_dataset(index, docker_image, dataset_dir_path)
    try:
        bridge_info = create_bridge_docker(index, docker_image, dataset)
    finally:
        discard_dataset(dataset)

    print("\n=========================")
    print(f"Bridge URL  : http://localhost:{bridge_info.host_port}")
    print(f"Container   : {bridge_info.container_name}")
    print(f"Dataset ini : {ini_file_path}")
    print("Bridge is running. Press Ctrl+C to stop it and tear it down.")
    print("=========================\n")

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        print("\nStopping bridge...")
        destroy_bridge_docker(bridge_info)

    return 0


def main(
    test_dir_path: str,
    init_file_path: str,
    dataset_dir_path: str,
    run_passthrough_args: Sequence[str],
    selected_filter: str | None,
) -> int:
    max_workers = e2e_common.CONFIG.max_workers
    docker_image = e2e_common.CONFIG.bridge_docker_image
    validate_input_paths(test_dir_path, init_file_path, dataset_dir_path)

    try:
        check_backend_ready()
    except RuntimeError as exc:
        print(f"Backend not ready: {exc}")
        return 1

    test_dir = Path(test_dir_path)
    test_files = discover_test_files(test_dir, selected_filter)
    if not test_files:
        print(f"No e2e test executables found in {test_dir_path}")
        return 1

    failed: list[str] = []
    list_passthrough_args = build_list_passthrough_args(selected_filter)

    # One flat queue across all binaries, so workers never idle waiting for a binary to finish.
    scheduled: list[tuple[Path, str]] = []
    for test_file in test_files:
        tests = list_tests(str(test_file), list_passthrough_args)
        if not tests:
            continue

        print(f"Found {len(tests)} tests in {test_file}")
        scheduled.extend((test_file, test_name) for test_name in tests)

    if not scheduled:
        filter_suffix = f" for filter '{selected_filter}'" if selected_filter else ""
        print(f"No tests matched{filter_suffix}.")
        return 1

    run_started_at = time.time()
    started_clock = e2e_common.clock_now()
    e2e_common.log(f"[RUN-START] {len(scheduled)} tests on {max_workers} workers at {started_clock}")

    dataset = prepare_dataset(max_workers, docker_image, dataset_dir_path)
    e2e_common.log(f"[DATASET] migrated and snapshotted in {time.time() - run_started_at:.2f}s")
    pool = BridgePool(max_workers, dataset, docker_image)

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [
                executor.submit(run_single_test, pool, str(test_file), test_name, init_file_path, run_passthrough_args)
                for test_file, test_name in scheduled
            ]

            for future in as_completed(futures):
                try:
                    test_name, success, rc, out, err = future.result()
                except MongoUnavailable as exc:
                    print(f"Aborting the run, MongoDB is unavailable: {exc}")
                    executor.shutdown(wait=False, cancel_futures=True)
                    return 1
                print_result(test_name, success, rc, out, err)
                if not success:
                    failed.append(test_name)
    finally:
        pool.close()
        discard_dataset(dataset)

    total_elapsed = e2e_common.format_elapsed(time.time() - run_started_at)
    e2e_common.log(
        f"[RUN-STOP] start={started_clock} stop={e2e_common.clock_now()} "
        f"total={total_elapsed} failed={len(failed)}/{len(scheduled)}"
    )

    summary_lines = [
        "",
        "=========================",
        f"log file    : {e2e_common.LOG_FILE}",
        f"tests run   : {len(scheduled)}",
        f"total time  : {total_elapsed}",
        f"failed tests: {failed}",
        "=========================",
    ]
    for line in summary_lines:
        print(line)
    e2e_common.log("\n".join(["[E2E-SUMMARY]", *summary_lines[1:]]))
    return len(failed)


if __name__ == "__main__":
    args, selected_filter, run_passthrough_args = parse_cli_args(sys.argv[1:])
    e2e_common.set_config(build_config(args))
    has_explicit_targets = (
        any(value is not None for value in (args.tests_dir, args.dataset_dir)) or args.start_bridge
    )

    ensure_python_environment(sys.argv[1:], args.setup_python, has_explicit_targets)
    load_runtime_dependencies()

    if args.start_bridge:
        dataset_dir_path = resolve_input_path(args.dataset_dir or DEFAULT_DATASET_DIR)
        raise SystemExit(run_standalone_bridge(args.index, args.docker_image, dataset_dir_path))

    test_dir_path = resolve_tests_dir_path(args.tests_dir or DEFAULT_TESTS_DIR)
    dataset_dir_path = resolve_input_path(args.dataset_dir or DEFAULT_DATASET_DIR)
    init_file_path = resolve_dataset_ini_path(dataset_dir_path)

    result = main(
        test_dir_path,
        init_file_path,
        dataset_dir_path,
        run_passthrough_args,
        selected_filter,
    )
    raise SystemExit(0 if result == 0 else 1)

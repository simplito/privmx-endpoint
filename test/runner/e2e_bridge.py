from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import e2e_common

requests = None
MongoClient = None

BACKEND_READY_TIMEOUT_SECONDS = 5
# Per-test writes ride out an election or a container restart, like the bridge start timeout.
MONGO_PRIMARY_TIMEOUT_SECONDS = 30
READY_POLL_INTERVAL_SECONDS = 0.1
# Each container check spawns a docker CLI process, so it runs far less often than the HTTP poll.
CONTAINER_CHECK_INTERVAL_SECONDS = 2.0


@dataclass
class BridgeInfo:
    host_port: int
    container_name: str
    mongo_url: str
    db: Any
    mongo_client: Any


def load_runtime_dependencies() -> None:
    global requests, MongoClient

    import requests as requests_module
    from pymongo import MongoClient as mongo_client_class

    requests = requests_module
    MongoClient = mongo_client_class


class MongoUnavailable(RuntimeError):
    """Mongo itself is down, so every further test would fail the same way; the run aborts instead."""


def wait_for_writable_primary(client: Any, timeout_seconds: int = MONGO_PRIMARY_TIMEOUT_SECONDS) -> None:
    # directConnection skips primary selection, so a write during an election fails with
    # NotWritablePrimary. Mongo runs as a one-node replica set, so it elects itself shortly.
    deadline = time.monotonic() + timeout_seconds
    last_state = None
    while True:
        try:
            if client.admin.command("hello").get("isWritablePrimary"):
                return
            last_state = "secondary"
        except Exception as exc:
            last_state = str(exc)
        if time.monotonic() >= deadline:
            raise MongoUnavailable(f"MongoDB did not become a writable primary in {timeout_seconds}s ({last_state}).")
        time.sleep(0.2)


def check_backend_ready() -> None:
    hint = "Start it with 'docker compose up -d' from the test/env/ directory (see test/env/compose.yaml)."

    mongo_port = e2e_common.CONFIG.mongo_port
    docker_network = e2e_common.CONFIG.docker_network

    try:
        client = MongoClient(
            f"mongodb://localhost:{mongo_port}/?directConnection=true",
            serverSelectionTimeoutMS=BACKEND_READY_TIMEOUT_SECONDS * 1000,
        )
        try:
            wait_for_writable_primary(client, MONGO_PRIMARY_TIMEOUT_SECONDS)
        finally:
            client.close()
    except Exception as exc:
        raise RuntimeError(f"MongoDB is not usable at localhost:{mongo_port}: {exc} {hint}") from exc

    rc, _, _ = e2e_common.run_command(["docker", "network", "inspect", docker_network])
    if rc != 0:
        raise RuntimeError(f"Docker network '{docker_network}' was not found. {hint}")


def print_container_logs(container_name: str) -> None:
    try:
        print(f"\n--- LOGS FOR {container_name} ---")
        rc, stdout, stderr = e2e_common.run_command(["docker", "logs", "--tail", "50", container_name])
        if rc == 0:
            print(e2e_common.decode_output(stdout))
        else:
            print(f"Could not retrieve container logs (exit {rc}): {e2e_common.decode_output(stderr)}")
        print("--- END LOGS ---\n")
    except Exception:
        print("Could not retrieve container logs.")


def load_mongo_dataset(db: Any, dataset_path: str) -> None:
    full_path = Path(dataset_path) / "mongo_collections"
    if not full_path.exists():
        return

    wait_for_writable_primary(db.client)

    for file_path in sorted(full_path.iterdir()):
        if file_path.suffix != ".json":
            continue

        collection_name = file_path.stem
        try:
            with open(file_path, "r", encoding="utf-8") as file_handle:
                docs = json.load(file_handle)

            if isinstance(docs, list) and docs:
                db[collection_name].insert_many(docs)
        except Exception as exc:
            print(f"Failed to load {file_path.name}: {exc}")


def stage_storage(dataset_path: str) -> Path | None:
    # Staged once per run: docker cp keeps the modes, and the bridge user needs to write the files.
    full_path = Path(dataset_path) / "storage"
    if not full_path.exists():
        return None
    staged_storage = Path(tempfile.mkdtemp(prefix="privmx_e2e_storage_")) / "storage"
    shutil.copytree(full_path, staged_storage)
    for entry in (staged_storage, *staged_storage.rglob("*")):
        os.chmod(entry, 0o777)
    return staged_storage


def copy_storage(storage_dir: Path | None, bridge_container_name: str) -> None:
    if storage_dir is None:
        return
    e2e_common.require_command_success(
        ["docker", "cp", str(storage_dir), f"{bridge_container_name}:/work/privmx-bridge"],
        action="Loading bridge dataset",
    )


@dataclass
class Dataset:
    # collection name -> (creation options, index specs, documents), from a migrated and seeded database
    collections: dict[str, tuple[dict[str, Any], list[Any], list[Any]]]
    storage_dir: Path | None
    migration_id: str | None


def snapshot_database(db: Any) -> dict[str, tuple[dict[str, Any], list[Any], list[Any]]]:
    # Options come along because a capped collection or a validator restored as a plain one fails silently.
    collections: dict[str, tuple[dict[str, Any], list[Any], list[Any]]] = {}
    views: dict[str, tuple[dict[str, Any], list[Any], list[Any]]] = {}
    for entry in db.list_collections():
        name = entry["name"]
        if name.startswith("system."):
            continue
        options = entry.get("options", {})
        if entry.get("type") == "view":
            views[name] = (options, [], [])
            continue
        indexes = [
            {key: value for key, value in spec.items() if key not in ("v", "ns")}
            for spec in db[name].list_indexes()
            if spec["name"] != "_id_"
        ]
        collections[name] = (options, indexes, list(db[name].find()))
    # A view reads a collection, so it can only be created once that collection is back.
    return {**collections, **views}


def restore_database(db: Any, dataset: Dataset) -> None:
    wait_for_writable_primary(db.client)
    for name, (options, indexes, docs) in dataset.collections.items():
        db.create_collection(name, **options)
        if indexes:
            db.command("createIndexes", name, indexes=indexes)
        if docs:
            db[name].insert_many(docs)


# A bridge whose database is about to be snapshotted gets SIGTERM first, so no write is torn mid-flight.
def stop_container(container_name: str) -> None:
    e2e_common.run_command(["docker", "stop", "-t", str(e2e_common.STOP_GRACE_SECONDS), container_name])


def ensure_container_running(container_name: str) -> None:
    try:
        stdout, _ = e2e_common.require_command_success(
            ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
            action=f"Checking container state for {container_name}",
        )
        is_running = e2e_common.decode_output(stdout).strip() == "true"
    except Exception as exc:
        raise RuntimeError(f"Container check failed: {exc}") from exc

    if not is_running:
        print_container_logs(container_name)
        raise RuntimeError(f"Container {container_name} stopped unexpectedly.")


def wait_for_server_ready(port: int, container_name: str, timeout_seconds: int = 60) -> None:
    url = f"http://localhost:{port}/privmx-configuration.json"
    deadline = time.time() + timeout_seconds
    next_container_check = 0.0

    while time.time() < deadline:
        try:
            response = requests.get(url, timeout=2)
            if response.ok:
                return
        except Exception:
            pass

        now = time.time()
        if now >= next_container_check:
            next_container_check = now + CONTAINER_CHECK_INTERVAL_SECONDS
            ensure_container_running(container_name)

        time.sleep(READY_POLL_INTERVAL_SECONDS)

    print_container_logs(container_name)
    raise RuntimeError(f"Server failed to start on port {port} within {timeout_seconds}s")


def resolve_dataset_migration_id(dataset_dir_path: str) -> str | None:
    migration_file = Path(dataset_dir_path) / "migration.json"
    if not migration_file.exists():
        return None

    try:
        with open(migration_file, "r", encoding="utf-8") as file_handle:
            migrations = json.load(file_handle)
    except Exception as exc:
        print(f"Failed to read {migration_file}: {exc}")
        return None

    if not isinstance(migrations, list):
        return None

    successful = [entry for entry in migrations if entry.get("status") == "SUCCESS" and entry.get("_id")]
    if not successful:
        return None

    latest = max(successful, key=lambda entry: entry.get("endDate") or entry.get("startDate") or 0)
    return latest["_id"]


def create_bridge_docker(index: int, docker_image: str, dataset: Dataset) -> BridgeInfo:
    """Seeds the database and storage before the first boot, so the bridge starts only once."""
    config = e2e_common.CONFIG
    host_port = config.bridge_base_port + index
    container_name = f"{config.name_prefix}_worker_{index}"
    db_name = f"{config.name_prefix}_db_{index}"
    # Inside the network mongo always listens on its own port; only the host side is configurable.
    internal_mongo_url = f"mongodb://{config.mongo_host_in_network}:27017/{db_name}"
    local_mongo_url = f"mongodb://localhost:{config.mongo_port}/{db_name}?directConnection=true"

    env_list = [
        "PRIVMX_PORT=3000",
        f"PRIVMX_MONGO_URL={internal_mongo_url}",
        "PRIVMX_WORKERS=1",
        "PMX_MEDIA_SERVER_ALLOW_SELF_SIGNED_CERTS=true",
        "PMX_STREAM_ENABLED=true",
        "PRIVMX_HOSTNAME=0.0.0.0",
        "PMX_STREAMS_MEDIA_SERVER=janus",
        "PMX_STREAMS_TURN_SERVER=turn:127.0.0.1:3478",
        "PMX_STREAMS_TURN_SERVER_SECRET=my-secret-key",
    ]
    if dataset.migration_id:
        env_list.append(f"PMX_MIGRATION={dataset.migration_id}")

    # Keep server selection well under the primary wait, so an unreachable mongo still gets retried.
    mongo_client = MongoClient(local_mongo_url, serverSelectionTimeoutMS=BACKEND_READY_TIMEOUT_SECONDS * 1000)
    bridge_info = BridgeInfo(
        host_port=host_port,
        container_name=container_name,
        mongo_url=internal_mongo_url,
        db=mongo_client[db_name],
        mongo_client=mongo_client,
    )
    try:
        e2e_common.run_command(["docker", "rm", "-f", container_name])
        wait_for_writable_primary(mongo_client)
        mongo_client.drop_database(db_name)
        restore_database(bridge_info.db, dataset)

        cmd = [
            "docker",
            "create",
            "--name",
            container_name,
            "-p",
            f"{host_port}:3000",
            "--network",
            config.docker_network,
            "--label",
            "com.docker.compose.project=endpoint_e2e_testing",
            "--label",
            "com.docker.compose.service=e2e_worker",
            "--label",
            "com.docker.compose.oneoff=False",
        ]
        for env_var in env_list:
            cmd.extend(["-e", env_var])
        cmd.extend(["--add-host", "host.docker.internal:host-gateway", docker_image])

        e2e_common.require_command_success(cmd, action=f"Creating bridge container {container_name}")
        copy_storage(dataset.storage_dir, container_name)
        e2e_common.require_command_success(["docker", "start", container_name], action=f"Starting {container_name}")
        wait_for_server_ready(host_port, container_name)
    except Exception:
        destroy_bridge_docker(bridge_info)
        raise
    return bridge_info


def destroy_bridge_docker(bridge_info: BridgeInfo) -> None:
    try:
        bridge_info.mongo_client.drop_database(bridge_info.db.name)
        bridge_info.mongo_client.close()
    except Exception:
        pass
    e2e_common.run_command(["docker", "rm", "-f", bridge_info.container_name])


def prepare_dataset(index: int, docker_image: str, dataset_dir_path: str) -> Dataset:
    """Pays the two boots every test used to need once per run, and snapshots the result.

    The first boot migrates an empty database up to PMX_MIGRATION; the second runs the migrations past it on the
    seeded data. Test bridges then start on a fully migrated database and boot only once.
    """
    dataset = Dataset(
        collections={},
        # Staged before the first boot, so a migration that reads the files sees them.
        storage_dir=stage_storage(dataset_dir_path),
        migration_id=resolve_dataset_migration_id(dataset_dir_path),
    )
    try:
        for seed in (True, False):
            bridge_info = create_bridge_docker(index, docker_image, dataset)
            try:
                stop_container(bridge_info.container_name)
                if seed:
                    load_mongo_dataset(bridge_info.db, dataset_dir_path)
                dataset.collections = snapshot_database(bridge_info.db)
            finally:
                destroy_bridge_docker(bridge_info)
    except Exception:
        discard_dataset(dataset)
        raise
    return dataset


def discard_dataset(dataset: Dataset) -> None:
    if dataset.storage_dir is not None:
        shutil.rmtree(dataset.storage_dir.parent, ignore_errors=True)

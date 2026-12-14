# Test environment

[`scripts/run_tests.sh`](../scripts/README.md) is the front door for running the suites, and [`scripts/bridge.sh`](../scripts/README.md#running-a-bridge-manually) for a Bridge to poke at by hand. This document describes what sits underneath them — the e2e runner, the backend it needs, and the datasets — for when you want to drive them directly.

## Layout

| Path | Contents |
|------|----------|
| `tests/unit/` | Unit tests: no backend, no Docker |
| `tests/e2e/` | E2E tests: each one runs against its own Bridge |
| `fixtures/` | Shared fixtures and test bases (`BaseTest.hpp`, `BaseGroupTest.hpp`, …), on the include path |
| `runner/e2e_runner.py` | Runner entry point: discovers binaries, schedules tests, manages Bridges |
| `runner/e2e_bridge.py`, `e2e_tests.py`, `e2e_common.py` | Runner internals |
| `runner/logs/` | One log file per runner invocation |
| `env/compose.yaml` | Backend containers: MongoDB (replica set), Janus, Coturn, and the shared docker network |
| `env/datasets/` | The Bridge snapshots tests are seeded from (generated, git-ignored) |
| `env/create_dataset/` | The tool that produces those snapshots |
| `tools/` | Key tree dump utilities (see [tools/README.md](tools/README.md)) |

## Prerequisites

Build with `PRIVMX_ENABLE_TESTS` and `PRIVMX_ENABLE_TESTS_E2E` (both are on in the build scripts). When you built with Conan, source the run environment first or every test will fail:

```bash
source build/build/Debug/generators/conanrun.sh
```

### Backend

E2E tests need MongoDB on `localhost:27017` and the `endpoint_e2e_testing_network` docker network — the runner refuses to start without them. Both come from `env/compose.yaml`:

```bash
docker compose up -d      # from test/env/
docker compose down
```

`run_tests.sh` and `bridge.sh` bring this up and tear it down for you; do it by hand only when driving `e2e_runner.py` yourself.

To run beside other stacks on the same docker host, point the runner elsewhere with `--mongo-port`, `--mongo-host` (Mongo's name in the network), `--network`, `--bridge-port` (host port of the first Bridge) and `--name-prefix` (container and database names), or with the matching `PRIVMX_E2E_*` variables — see [Driving the e2e runner directly](#driving-the-e2e-runner-directly). These point the runner at a backend that is already somewhere else; `compose.yaml` above still publishes Mongo on 27017 under its own names, so a second stack from it needs that file edited too.

### Python

The runner keeps its own virtual environment in `test/runner/.venv`, built from `runner/requirements.txt` (`requests`, `pymongo`). It bootstraps and re-executes itself on the first run that finds the dependencies missing, so setup is usually automatic. To do it up front:

```bash
python3 test/runner/e2e_runner.py --setup-python
```

### Stream API

Stream tests need at least one video device that is actually streaming. A virtual camera works — for example [akvcam](https://github.com/webcamoid/akvcam):

```bash
git clone https://github.com/webcamoid/akvcam.git
cd akvcam/src/
make
sudo make dkms_install
sudo mkdir -p /etc/akvcam
sudo cat > /etc/akvcam/config.ini << EOF
[Cameras]
cameras/size = 2

cameras/1/type = output
cameras/1/mode = mmap, userptr, rw
cameras/1/description = Virtual Camera (output device)
cameras/1/formats = 1, 2
cameras/1/videonr = 7

cameras/2/type = capture
cameras/2/mode = mmap, rw
cameras/2/description = Virtual Camera
cameras/2/formats = 1, 2
cameras/2/videonr = 9

[Formats]
formats/size = 2

formats/1/format = YUY2
formats/1/width = 640
formats/1/height = 480
formats/1/fps = 30

formats/2/format = RGB24, YUY2
formats/2/width = 640
formats/2/height = 480
formats/2/fps = 20/1, 15/2

[Connections]
connections/size = 1
connections/1/connection = 1:2
EOF
sudo chmod -vf 644 /etc/akvcam/config.ini
```

```bash
sudo modprobe videodev
sudo insmod akvcam.ko
```

## Driving the e2e runner directly

`run_tests.sh` calls this for you; call it yourself when you need flags it does not expose. With no arguments it uses both defaults:

```bash
python3 test/runner/e2e_runner.py
```

| Option | Description |
|--------|-------------|
| `--tests-dir DIR` | Directory with the `test_e2e_*` binaries, or a CMake build root — `build/test` is used automatically when it exists (default: `build`) |
| `--dataset-dir DIR` | Dataset to seed each Bridge with; `ServerData.ini` is read from inside it, so it is never passed separately (default: `test/env/datasets/Dataset`) |
| `--max-workers N` | Tests in parallel (default: 4) |
| `--timeout-per-test SECONDS` | Timeout for a single test (default: 300) |
| `--retry-count N` | Retries of a failed test, each on a fresh Bridge (default: 1) |
| `--docker-image IMAGE` | Bridge image (default: `hub.simplito.com/privmx/privmx-bridge:dev`) |
| `--mongo-port PORT` | Host port of MongoDB (default: 27017) |
| `--mongo-host NAME` | MongoDB's name inside the docker network (default: `test_mongodb`) |
| `--network NAME` | Docker network the Bridges join (default: `endpoint_e2e_testing_network`) |
| `--bridge-port PORT` | Host port of the first Bridge, worker N takes `PORT + N` (default: 3001) — a run needs `--max-workers` + 1 free ports from here, the last one for the Bridge that migrates the dataset |
| `--name-prefix PREFIX` | Prefix of the container and database names (default: `privmx_e2e`) |
| `--setup-python` | Create/update `test/runner/.venv` and exit |
| `--start-bridge` | Start one seeded Bridge and block until `Ctrl+C` instead of running tests — this is what `bridge.sh` wraps |
| `--index N` | Worker index for `--start-bridge`: container name and host port `--bridge-port + N` |

Every setting in the table also reads a `PRIVMX_E2E_<SETTING>` variable — `--max-workers` from `PRIVMX_E2E_MAX_WORKERS`, `--mongo-host` from `PRIVMX_E2E_MONGO_HOST` — and the flag wins over it. Put the docker host's coordinates in the environment once and pass the rest per run. The last three pick what this invocation does, so they are flags only.

The dataset is migrated and seeded once at the start, and each worker runs **one Bridge for the whole run**, booted once on that seeded database; nothing is reset between tests. Every test runs with `--own_context`: its fixture (`fixtures/OwnDataset.hpp`) creates two Contexts of its own in the dataset's Solution, registers user_1..user_3 in them under fresh keys, and builds the containers it reads (`Thread_1`, `Group_4`, ...) with the same code that generates `ServerData.ini` (`env/create_dataset/DatasetBuilder.hpp`). Tests read the dataset through `openDataset()` with the same keys as before and get their own objects. A failing test gets a fresh Bridge and is retried once. If MongoDB itself stops answering, the run aborts. Paths are resolved relative to the current directory, then `test/runner/`, then `test/`, then the repository root, so both of these work:

```bash
python3 test/runner/e2e_runner.py --tests-dir build --dataset-dir env/datasets/Dataset
python3 test/runner/e2e_runner.py --tests-dir build --dataset-dir test/env/datasets/Dataset
```

### GTest arguments

`--gtest_filter` is handled by the runner itself: it decides which binaries and which tests get scheduled, so it must be passed to the runner rather than to the binaries.

```bash
python3 test/runner/e2e_runner.py --gtest_filter=CoreTest.listContextUsers
python3 test/runner/e2e_runner.py --gtest_filter=CoreTest.*
```

Any other argument is forwarded verbatim to each test executable:

```bash
python3 test/runner/e2e_runner.py -- --gtest_repeat=2 --gtest_break_on_failure
```

`--ini_file_path`/`-i` and `--bridge_url`/`-b` are managed by the runner and rejected if you try to forward them: each test is pointed at its own Bridge.

## Datasets

A dataset is a snapshot of a seeded Bridge. The runner restores that state before every test, from:

| Entry | Purpose |
|-------|---------|
| `ServerData.ini` | Solution, context ids, API key, and user keys the tests log in with |
| `mongo_collections/*.json` | Collections inserted into the database before each test |
| `storage/` | Files copied into the Bridge container |
| `migration.json` | Pins the Bridge to the migration the dataset was created at |

Datasets are generated, not stored in the repository (`env/datasets/` is git-ignored). Create the default `env/datasets/Dataset` before the e2e tests with [`scripts/generate_test_dataset.sh`](../scripts/README.md#datasets) (CI runs it as a separate step), using the same build and Bridge image as the tests. Create or refresh one yourself with [`scripts/dataset.sh`](../scripts/README.md#datasets), which wraps the tool in `env/create_dataset/` (it needs a build with `test_env_DockerSetupData` in `build/test`, or in `$DATASET_TESTS_DIR`, and uses ports 12345/12346):

```bash
./scripts/dataset.sh Dataset -i hub.simplito.com/privmx/privmx-bridge -v dev
./env/create_dataset/main.sh --help     # advanced options
```

Without a name, a dataset is created as `env/datasets/Dataset_YYYY-mm-dd_HH-MM`.

When you change the data the server produces, generating a new dataset is recommended — but keep running the tests against the older ones too, to check backward compatibility.

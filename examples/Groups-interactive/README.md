## GROUPS-INTERACTIVE

The same interactive chat as `Threads-interactive`, with one difference that is the whole point of the
example: **the messages are not kept in a PrivMX container**. They are sealed with `GroupApi::encrypt` and
appended to a plain text file belonging to the application. The Group decides who can read; where the sealed
bytes end up is the application's own business.

[MessageLog.hpp](MessageLog.hpp) is the only place that knows where the messages live. It has two operations,
`append` and `readAll`, and `main.cpp` never looks past them - replace its body with a database and the rest
of the example is unchanged. The log is append-only: no editing, no deleting.

### The user verifier in this example

[SilentUserVerifier.hpp](SilentUserVerifier.hpp) accepts every key, exactly as the library's default verifier
does. It exists only because the default one writes a warning to `std::cerr`, and any stray write to the
terminal scrambles the ncurses screen. It is not an example of how to verify users — for that see
[using_verification](../minimal_examples/using_verification).

### BUILD AND RUN THE EXAMPLE
To build this example project - follow the steps of how to set up the Conan manager (described in the main
README.md file of the PrivMX Endpoint repository).

Next - run the provided build.sh script.

#### How to start the built executable?
```bash
cd ./build
```
Call the `source` command once:
```bash
source ./build/Release/generators/conanrun.sh
```

Now you can run the built app:
```bash
./groups_interactive <config file> [log directory] [user index]
```

The config file is either the example's own `.env`, or the `ServerData.ini` of a test dataset - the same file
`./scripts/bridge.sh` seeds a local Bridge from. With a dataset already running there is nothing to fill in:

```bash
./scripts/bridge.sh                     # in the repository root, leave it running
cd examples/Groups-interactive/build
./groups_interactive ../../../test/env/datasets/Dataset/ServerData.ini ./chat-logs 1
```

The log directory wins over `LOG_DIR` from the config and defaults to `./chat-logs`. The user index picks
`user_N` from the dataset and is ignored for a `.env` file. The Bridge is taken at port 3001, where
`./scripts/bridge.sh` puts it at index 0; for anything else set `BRIDGE_URL`, which overrides everything.

To see two people talking, start a second instance on the same log directory as a different user:

```bash
./groups_interactive <config> ./chat-logs 1    # first terminal
./groups_interactive <config> ./chat-logs 2    # second terminal
```

Use `:G` to list the Groups of the Context and `:USE <group id>` to enter one. The example does not create
Groups; `minimal_examples/using_group` shows how to create one and add members to it.

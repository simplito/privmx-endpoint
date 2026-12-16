## GROUPS-INTERACTIVE

The same interactive chat as `Threads-interactive`, with one difference that is the whole point of the
example: **the messages are not kept in a PrivMX container**. They are sealed with `GroupApi::encrypt` and
appended to a plain text file belonging to the application. Nothing stops that file from being a table in
your own database instead.

### What still needs PrivMX Bridge

The Bridge holds the Context, the users and their keys, and the Group's key tree. `GroupApi::create` takes a
`Connection`, and `getGroup`, `createGroup` and `addGroupMembers` all talk to it. So the example is **not** an
offline mode:

> PrivMX Bridge manages the identities and the Group keys. The content never passes through it, and does not
> have to live in one of its containers.

A Group is what decides who can read; where the sealed bytes end up afterwards is the application's decision.

### What this protects, and what it does not

The log file can be world-writable and the chat still holds up:

- **Authorship is signed.** `decrypt` returns the author, verified against the Group's membership, so what the
  example prints next to each message cannot be forged by editing the file.
- **Confidentiality does not depend on the file.** Anyone without the Group's key reads base64 noise.
- **Foreign envelopes are refused.** Every message is bound to a location derived from its Group, so a line
  copied from another Group's log fails to open.
- **Corrupt lines do not hide the rest.** Reading goes through `decryptMany`, which reports a bad item instead
  of throwing, and the example renders it as an unreadable line.

What an attacker with write access to the file *can* do is delete or truncate it, and reorder the lines. That
is an availability and ordering problem, not a confidentiality or authorship one. The example does not bind a
message to its position in the file, because the log is append-only and positions are assigned by whoever
appends first; if you need the order itself to be tamper-evident, bind each message to its index and
serialize the appends, or use the sequence API (`beginSequence` / `appendToSequence`), which signs an ordered
run of items from one author.

The log is append-only by design: there is no editing and no deleting of messages.

### The user verifier in this example

[SilentUserVerifier.hpp](SilentUserVerifier.hpp) accepts every key, exactly as the library's default verifier
does. It exists only because the default one writes a warning to `std::cerr`, and any stray write to the
terminal scrambles the ncurses screen. It is not an example of how to verify users: with a service to ask,
implement `UserVerifierInterface` against it; without one, `Connection::useKeyContinuity` gives a real
verifier that needs no service.

### Where to plug in your own storage

[MessageLog.hpp](MessageLog.hpp) is the only place that knows where the messages live. It has two operations,
`append` and `readAll`, and `main.cpp` never looks past them. Replace the class body with a database and the
rest of the example is unchanged.

The file writing deliberately does not use `std::ofstream`: it opens the file with `O_APPEND` and writes each
line in a single `write()`, so two processes appending at the same time cannot land inside each other's line.

### BUILD AND RUN THE EXAMPLE
To build this example project - follow the steps of how to set up the Conan manager (described in the main
README.md file of the PrivMX Endpoint repository).

Next - run the provided build.sh script.

#### Configuration

```
./groups_interactive <config file> [log directory] [user index]
```

The config file is either the example's own `.env`, or the `ServerData.ini` of a test dataset - the same file
`./scripts/bridge.sh` seeds a local Bridge from. With a dataset already running there is nothing else to fill
in:

```bash
./scripts/bridge.sh                     # in the repository root, leave it running
cd examples/Groups-interactive/build
./groups_interactive ../../../test/env/datasets/Dataset/ServerData.ini ./chat-logs 1
```

The log directory given as the second argument wins over `LOG_DIR` from the config, and defaults to
`./chat-logs`. The third argument picks `user_N` from the dataset and is ignored for a `.env` file, which
describes one user.

A dataset's `Login.instanceUrl` names the host but no port, on purpose: one dataset serves several Bridges,
each published on its own port (see `test/env/create_dataset/DockerSetupData.cpp`). The example therefore
takes the host from the ini and port **3001**, which is where `./scripts/bridge.sh` puts the Bridge at index
0. For any other index, or a Bridge somewhere else, set `BRIDGE_URL`, which overrides everything:

```bash
BRIDGE_URL=http://localhost:3002 ./groups_interactive ../../../test/env/datasets/Dataset/ServerData.ini
```

#### How to start the built executable?
```bash
cd ./build
```
Call the `source` command once:
```bash
source ./build/Release/generators/conanrun.sh
```

To see two people talking, start a second instance pointing at the same log directory but a different user,
and have both use the same Group:

```bash
./groups_interactive <config> ./chat-logs 1    # first terminal
./groups_interactive <config> ./chat-logs 2    # second terminal
```

New lines are picked up by re-reading the log, so a message shows up within a fraction of a second - there is
no subscription here, because the Bridge does not know these messages exist.

Use `:G` to list the Groups of the Context and `:USE <group id>` to enter one. The example does not create
Groups; `minimal_examples/using_group` shows how to create one and add members to it.

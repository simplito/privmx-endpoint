## MINIMAL EXAMPLES

One small, self-contained program per PrivMX Endpoint module, each showing the shortest path from a
`Connection` to the module's basic operations. Every example is its own Conan project: enter its directory and
run the provided `build.sh`, as described in that example's README.md.

All of them but `using_verification` take every key the Bridge serves on trust, which keeps them short and is not
what an application should do. `using_verification` is the one that answers that question properly.

| Example | Module | Shows |
|---------|--------|-------|
| [using_thread](using_thread) | `thread` | creating a Thread, sending and listing messages |
| [using_store](using_store) | `store` | creating a Store, writing, reading and updating files |
| [using_inbox](using_inbox) | `inbox` | creating an Inbox and sending entries over a public connection |
| [using_kvdb](using_kvdb) | `kvdb` | creating a KVDB, setting, reading and listing entries |
| [using_event](using_event) | `event` | emitting and receiving custom Context events |
| [using_group](using_group) | `group` | sealing a note for a Group, and a non-member gaining access to it |
| [using_lock](using_lock) | `lock` | acquiring, escalating and releasing a distributed lock |
| [using_search](using_search) | `search` | creating a Search Index, adding documents and searching them |
| [using_stream](using_stream) | `stream` | publishing and receiving audio in a Stream Room |
| [using_crypto](using_crypto) | `crypto` | generating a private key and deriving a public one |
| [using_context_users](using_context_users) | `core` | listing the users of a Context |
| [using_custom_fields](using_custom_fields) | `core` | querying containers by a custom field of their public meta |
| [using_verification](using_verification) | `core` | deciding whose key is whose, and keeping that decision across restarts |

`using_stream` is the one example that needs the library built with its WebRTC layer
(`-o "privmx-endpoint/*:with_webrtc=True"`, already set in its `conanfile.txt`); the rest build against the
default package.

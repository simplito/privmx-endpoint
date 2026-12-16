### The user verifier in this example

[SilentUserVerifier.hpp](SilentUserVerifier.hpp) accepts every key, exactly as the library's default verifier
does. It exists only because the default one writes a warning to `std::cerr`, and any stray write to the
terminal scrambles the ncurses screen. It is not an example of how to verify users: with a service to ask,
implement `UserVerifierInterface` against it; without one, `Connection::useKeyContinuity` gives a real
verifier that needs no service.

## BUILD AND RUN THE EXAMPLE
To build this example project - follow the steps of how to set up the Conan manager (described in the main README.md file of the PrivMX Endpoint repository).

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
./threads_interactive <path_to_env_config_file>
```
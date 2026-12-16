## BUILD AND RUN THE EXAMPLE
To build this example project - follow the steps of how to set up the Conan manager (described in the main README.md file of the PrivMX Endpoint repository).

Next - run the provided build.sh script.

Every other example takes the Bridge's word for every key it is handed. This one shows the two ways not to:
`Connection::setUserVerifier` with a verifier of the application's own ([AppServerUserVerifier.hpp](AppServerUserVerifier.hpp)),
or `Connection::useKeyContinuity` when there is no service to ask. Pick one - they are not layered.

[FilePinStore.hpp](FilePinStore.hpp) is what keeps that decision across restarts; without it every start trusts
the first key it sees again. Run the example twice to see the difference.

Fill in the placeholders at the top of [main.cpp](main.cpp). `groupId` has to be a Group this user belongs to -
reading it is what puts the verifier to work. The `acceptKeyChange` block keeps its placeholders on purpose and
prints the refusal.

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
./using_verification
```

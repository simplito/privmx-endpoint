## BUILD AND RUN THE EXAMPLE
To build this example project - follow the steps of how to set up the Conan manager (described in the main README.md file of the PrivMX Endpoint repository).

Next - run the provided build.sh script.

To link the library statically, pass the option to Conan instead of running the script:
```bash
conan install . --output-folder=build --build=missing -o "privmx-endpoint/*:shared=False"
```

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
./minimal_sample
```
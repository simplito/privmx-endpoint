## BUILD AND RUN THE EXAMPLE
To build this example project - follow the steps of how to set up the Conan manager (described in the main README.md file of the PrivMX Endpoint repository).

Unlike the other examples, this one needs the library built with its WebRTC layer - `StreamApi` and its headers
are only there when `with_webrtc=True`. The option is already set in this example's `conanfile.txt`, so the
provided build.sh script is enough, but Conan has to be able to resolve `libwebrtc/m125.1.0`.

Next - run the provided build.sh script.

The example sends audio only: it captures a single track from the first available recording device and
subscribes to the audio tracks published by the other participants of the Stream Room.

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
./using_stream
```

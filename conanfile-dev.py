from conan import ConanFile
from conan.tools.files import copy
from conan.tools.cmake import CMakeToolchain, CMake, cmake_layout, CMakeDeps
import os


class PrivmxEndpointDevRecipe(ConanFile):
    name = "privmx-endpoint"
    package_type = "library"
    license = "PrivMX Free License"

    settings = "os", "compiler", "build_type", "arch"
    options = {
        "shared": [True, False],
        "fPIC": [True, False],
        "private_headers": [True, False],
        "with_webrtc": [True, False],
        "with_cli": [True, False],
        "with_tests": [True, False],
    }
    default_options = {
        "shared": True,
        "fPIC": False,
        "private_headers": False,
        "with_webrtc": False,
        "with_cli": False,
        "with_tests": True,
        "*:shared": True,
        "pson/*:fPIC": False,
        "sqlite3/*:enable_fts5": True,
        "poco/*:enable_jwt": False,
        "poco/*:enable_net": True,
        "poco/*:enable_pdf": False,
        "poco/*:enable_xml": True,
        "poco/*:enable_zip": False,
        "poco/*:enable_data": False,
        "poco/*:enable_fork": True,
        "poco/*:enable_json": True,
        "poco/*:enable_util": True,
        "poco/*:enable_redis": False,
        "poco/*:enable_crypto": True,
        "poco/*:enable_netssl": True,
        "poco/*:enable_mongodb": False,
        "poco/*:enable_pocodoc": False,
        "poco/*:enable_sevenzip": False,
        "poco/*:with_sql_parser": False,
        "poco/*:enable_cppparser": False,
        "poco/*:enable_data_odbc": False,
        "poco/*:enable_encodings": True,
        "poco/*:enable_data_mysql": False,
        "poco/*:enable_prometheus": False,
        "poco/*:enable_data_sqlite": False,
        "poco/*:enable_activerecord": False,
        "poco/*:enable_pagecompiler": False,
        "poco/*:enable_apacheconnector": False,
        "poco/*:enable_data_postgresql": False,
        "poco/*:enable_activerecord_compiler": False,
        "poco/*:enable_pagecompiler_file2page": False,
    }

    # Development recipe for a local checkout: the single entry point for local
    # and CI builds (conan install conanfile-dev.py -o with_webrtc=True ...).
    exports_sources = (
        "CMakeLists.txt",
        "LICENSE.md",
        "utils/*",
        "crypto/*",
        "rpc/*",
        "privfs/*",
        "endpoint/*",
    )

    def requirements(self):
        # private headers #include the dependencies' headers, so consumers must see them
        headers = bool(self.options.private_headers)
        self.requires("privmxdrvcrypto/1.0.4", transitive_headers=headers)
        self.requires("privmxdrvecc/1.0.3", transitive_headers=headers)
        self.requires("privmxdrvnet/1.0.3", transitive_headers=headers)
        self.requires("gmp/6.3.0", transitive_headers=headers)
        self.requires("openssl/[>=3.0 <3.1]")
        self.requires("poco/1.13.2", transitive_headers=headers)
        self.requires("pson/1.0.7", transitive_headers=headers)
        self.requires("sqlite3/[^3.50.4]", transitive_headers=headers)
        if self.options.with_webrtc:
            # consumers implementing WebRTCInterface call libwebrtc symbols directly
            self.requires("libwebrtc/m125.1.0", transitive_headers=headers, transitive_libs=headers)
        if self.options.with_cli:
            self.requires("readline/[^8.2.0]")
        if self.options.with_tests:
            self.requires("gtest/[^1.15.0]")

    def config_options(self):
        if self.settings.os == "Windows":
            self.options.rm_safe("fPIC")

    def configure(self):
        if self.options.shared:
            self.options.rm_safe("fPIC")

    def layout(self):
        cmake_layout(self)

    def generate(self):
        deps = CMakeDeps(self)
        deps.set_property("Pson::Pson", "cmake_target_name", "Pson")
        deps.generate()

        tc = CMakeToolchain(self)
        tc.variables["PRIVMX_CONAN"] = True
        tc.variables["PRIVMX_BUILD_ENDPOINT"] = True
        tc.variables["PRIVMX_DRIVER_CRYPTO"] = True
        tc.variables["PRIVMX_DRIVER_NET"] = True
        tc.variables["PRIVMX_BUILD_WITH_WEBRTC"] = bool(self.options.with_webrtc)
        tc.variables["USE_PREBUILT_WEBRTC"] = bool(self.options.with_webrtc)
        tc.variables["PRIVMX_BUILD_CLI"] = bool(self.options.with_cli)
        tc.variables["PRIVMX_ENABLE_TESTS"] = bool(self.options.with_tests)
        tc.variables["PRIVMX_INSTALL_PRIVATE_HEADERS"] = bool(self.options.private_headers)
        tc.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        copy(self, "LICENSE.md", src=self.source_folder, dst=os.path.join(self.package_folder, "licenses"))
        cmake = CMake(self)
        cmake.install()

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "privmxendpoint")

        external = [
            "gmp::gmp",
            "pson::Pson",
            "poco::poco",
            "privmxdrvcrypto::privmxdrvcrypto",
            "privmxdrvecc::privmxdrvecc",
            "privmxdrvnet::privmxdrvnet",
        ]
        stream_external = (external + ["libwebrtc::libwebrtc"]) if self.options.with_webrtc else external

        # libprivmx carries privfs, utils, crypto and rpc; every endpoint library links it,
        # so it is a component even when its private headers are not installed
        components = {
            "privmx": ([], external),
            "privmxendpointcore": (["privmx"], external),
            "privmxendpointcrypto": (["privmx", "privmxendpointcore"], external),
            "privmxendpointevent": (["privmx", "privmxendpointcore"], external),
            "privmxendpointgroup": (["privmx", "privmxendpointcore"], external),
            "privmxendpointthread": (["privmx", "privmxendpointcore", "privmxendpointgroup"], external),
            "privmxendpointstore": (["privmx", "privmxendpointcore", "privmxendpointgroup"], external),
            "privmxendpointkvdb": (["privmx", "privmxendpointcore", "privmxendpointgroup"], external),
            "privmxendpointlock": (["privmx", "privmxendpointcore"], external),
            "privmxendpointinbox": (
                ["privmx", "privmxendpointcore", "privmxendpointgroup", "privmxendpointstore", "privmxendpointthread"],
                external,
            ),
            "privmxendpointsearch": (
                [
                    "privmx",
                    "privmxendpointcore",
                    "privmxendpointgroup",
                    "privmxendpointstore",
                    "privmxendpointkvdb",
                    "privmxendpointlock",
                ],
                external + ["sqlite3::sqlite"],
            ),
            "privmxendpointstream": (
                ["privmx", "privmxendpointcore", "privmxendpointevent", "privmxendpointgroup"],
                stream_external,
            ),
        }

        for name, (internal, dependencies) in components.items():
            self.cpp_info.components[name].libs = [name]
            self.cpp_info.components[name].set_property("cmake_target_name", "privmxendpoint::" + name)
            self.cpp_info.components[name].requires = internal + dependencies

# Build and API

## Published v2.0.0

The published tag builds from the C source with CMake and a C11 compiler.

```sh
git clone --branch v2.0.0 https://github.com/RlxChap2/MASC-256.git
cd MASC-256
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

`masc256_seal` and `masc256_open` take byte buffers, their capacities, a key and optional associated data. The detached `masc256_encrypt` and `masc256_decrypt` operate on the data buffer in place and take a caller-supplied nonce. Keep the packet and associated data together at the protocol level. The packet carries the nonce and tag. [Published C header](https://github.com/RlxChap2/MASC-256/blob/v2.0.0/include/acc_crypto.h)

## 2.1.0 development draft

When using the reworked source, install CMake 3.20 or later, a C11 compiler and libsodium development files. The build exports `MASC256::masc256`. The legacy packet stays unchanged. The new `masc256_xchacha_*` API uses a separate 32-byte key and a different packet format. The [v2 specification](https://github.com/RlxChap2/MASC-256/wiki/V2-Specification) describes both layouts.

Linux builds can locate libsodium through pkg-config. On macOS, Homebrew provides libsodium and pkgconf. On Windows, use a matching vcpkg triplet or point CMake at the include directory and an MSVC library with `Sodium_INCLUDE_DIR` and `Sodium_LIBRARY`. For the official v143 Release static package, set `Sodium_USE_STATIC_LIBS=ON` and `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`. [libsodium installation](https://doc.libsodium.org/installation)

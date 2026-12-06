# Native code for Linux64

Delphi's Linux compiler has no inline assembler, so the one kernel that needs CPU
instructions Pascal can't express lives here as C. It is linked as a static
library, the same way Delphi's own RTL links `libpcre_PIC.a`.

| File | What it is |
| --- | --- |
| `holon_sha256ni.c` | SHA-256 compression on the x86 SHA extensions (SHA-NI), plus a CPUID check. **Generated** by `tools/gen_sha256ni.py`, together with the Win32/Win64 inline-assembly version `src/Holon.CSPRNG.Algorithms.SHA256NI.inc`, from one description, so the two can't drift apart. Don't edit it by hand. |
| `linux64/libholonsha256ni.a.sha256` | SHA-256 of the release build of the library. |
| `linux64/libholonsha256ni.a` | The compiled library. **Not in the source tree**: download it from the release or build it (below). Git ignores it. |

## It is optional

Without the library everything still builds and works on Linux64: SHA-256 (and so
HMAC_DRBG with SHA-224/256) uses the portable Pascal kernel. The SHA-NI kernel
makes SHA-256 about 5× faster and HMAC_DRBG with SHA-256 about 3.5× faster on a
CPU with SHA-NI (see `docs/benchmarks.md`). Win32 and Win64 don't need the
library; they have the same kernel as inline assembly.

## Getting the library

### Option 1: download the release build

```
python tools/fetch_native.py
```

This downloads `libholonsha256ni.a` from the GitHub release
[`libholonsha256ni-v1`](https://github.com/jimmckeeth/DelphiCSPRNG/releases/tag/libholonsha256ni-v1)
to `src/native/linux64/` and refuses it unless its SHA-256 matches
`linux64/libholonsha256ni.a.sha256`. To download it by hand instead, save the
release asset there and check it:

```
cd src/native/linux64
sha256sum -c libholonsha256ni.a.sha256                      # Linux
certutil -hashfile libholonsha256ni.a SHA256                # Windows: compare with the .sha256 file
```

### Option 2: build it with the script

You need clang and llvm-ar from LLVM (the release file was built with LLVM
22.1.8). No Linux headers or sysroot are needed, so it cross-compiles from
Windows as well as building on Linux.

- Windows: `winget install LLVM.LLVM` (or the installer from
  <https://github.com/llvm/llvm-project/releases>). The script also looks in
  `C:\Program Files\LLVM\bin` if it isn't on the PATH.
- Fedora: `sudo dnf install clang llvm`
- Debian/Ubuntu: `sudo apt install clang llvm`
- macOS: `brew install llvm`

Then, from the repo root:

```
python tools/build_native.py            # writes src/native/linux64/libholonsha256ni.a
python tools/build_native.py --check    # builds in a temp folder, compares with the release checksum
```

`--check` prints `identical to the release library` when your build matches the
release file byte for byte, which shows the release file was built from this
source. With a different LLVM version the bytes (and the checksum) may differ
while the code behaves the same.

### Option 3: build it by hand

These are the commands the script runs, from the repo root. Run them in a shell
where `clang` and `llvm-ar` are on the PATH; on Windows use `cmd` or PowerShell
the same way.

```
clang --target=x86_64-linux-gnu -ffreestanding -fPIC -O2 -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -c src/native/holon_sha256ni.c -o holon_sha256ni.o
llvm-ar rcsD src/native/linux64/libholonsha256ni.a holon_sha256ni.o
```

What the options are for:

- `--target=x86_64-linux-gnu`: produce a Linux ELF object even when cross-compiling
  from Windows or macOS. It may be dropped when building natively on x86_64 Linux.
- `-ffreestanding`: the file only uses clang's own headers (`stdint.h`,
  `immintrin.h`, `cpuid.h`), so no C library headers are needed.
- `-fPIC`: Delphi links Linux64 executables and shared objects as
  position-independent code.
- `-fno-stack-protector`: the object then needs no `__stack_chk_fail` from libc,
  so it has no undefined symbols at all.
- `-fno-asynchronous-unwind-tables -fno-ident`, `llvm-ar ... D`: smaller,
  deterministic output, so builds can be compared byte for byte.

No `-msha` or `-msse4.1` is needed: the kernel function carries
`__attribute__((target("sha,ssse3,sse4.1")))`, and the library checks the CPU
before Delphi registers the kernel, so the result still runs on CPUs without
SHA-NI (with the Pascal kernel). GCC should also build it on x86_64 Linux
(`gcc -O2 -fPIC -ffreestanding -fno-stack-protector -c ...`, then `ar rcs ...`),
since it supports the same attribute and headers, but that hasn't been tested.

To check the result, `llvm-nm src/native/linux64/libholonsha256ni.a` should list
`holon_sha256ni_blocks` and `holon_sha256ni_supported` as defined (`T`) and
nothing as undefined (`U`).

If you change the kernel, edit `tools/gen_sha256ni.py`, not the C file, and run
`python tools/gen_sha256ni.py` before building, so the Windows `.inc` changes with
it.

## Using it in a project

1. Put `libholonsha256ni.a` in a folder on the project's search path. The repo's
   own projects have `src\native\linux64` on theirs.
2. Define `HOLON_CSPRNG_SHANI_LINUX` for the Linux64 platform (Project Options >
   Building > Delphi Compiler > Conditional defines, target "Linux 64-bit
   platform"). The tests and benchmark in this repo do this automatically when
   `src\native\linux64\libholonsha256ni.a` exists.

`Holon.CSPRNG.Algorithms.HMACDRBG` then declares the two functions with
`external 'libholonsha256ni.a'`, and the linker looks for the library on the
search path. With the define and no library, linking fails with
`unable to find library -lholonsha256ni`. The define is ignored on every other
target and when `HOLON_CSPRNG_PUREPASCAL` is defined.

At startup the kernel is registered only if the CPU reports SHA-NI, SSSE3 and
SSE4.1; otherwise the Pascal kernel is used. To see which one runs, the benchmark
prints `SHA-256:  active kernel SHA-NI` (or `Pascal`, with
`(SHA-NI kernel not compiled in)` when the define is missing). In code,
`SHA256NICompiledIn` and `SHA256ActiveKernelName` tell you. The DUnitX suite
cross-checks every registered kernel against the Pascal one and runs the NIST
HMAC_DRBG vectors through each.

## Making a new release build

1. `python tools/gen_sha256ni.py`, then `python tools/build_native.py`.
2. Commit the new `holon_sha256ni.c` and update
   `linux64/libholonsha256ni.a.sha256` with the SHA-256 the script prints.
3. Create a new GitHub release (`libholonsha256ni-v2`, ...) from that commit with
   the library attached, and change `RELEASE_TAG` in `tools/fetch_native.py` and the
   link above.

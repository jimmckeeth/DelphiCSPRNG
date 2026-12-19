# [DelphiCSPRNG](https://github.com/jimmckeeth/DelphiCSPRNG) <img align="left" style="float: left;" src="./docs/TCSPRNG.webp" alt="TCSPRNG" />
_A cross-platform Cryptographically-Secure Pseudo-Random Number Generator for Delphi_

Modern operating systems have a combination of True Random Number Generators (TRNG) and Cryptographically-Secure Random Number Generators. While traditional PRNGs have the potential to be faster I wanted a to make secure true random numbers easy to use. This library makes use of the platform secure random provider for each platform, with a common provider interface. I've only tested it on Win32, Win64, Android64, and Linux64. It is modular so you can just use the operating systems you want.

See [**prng-pascal**](https://github.com/jimmckeeth/prng-pascal) for _FASTER_ but less secure random options... 

There are some basic tests and a sample app. Open to feedback, [issues](https://github.com/jimmckeeth/DelphiCSPRNG/issue) reports, and [pull requests](https://github.com/jimmckeeth/DelphiCSPRNG/fork). Especially if you want to test it on Apple hardware.

**Disclaimer**: _Make sure you understand any code before using it for anything important._ Just because I am calling this "Cryptographically-Secure" doesn't necessarily mean it is secure or suitable for cryptography.

## Basic usage

```pascal
uses Holon.CSPRNG, Holon.CSPRNG.Interfaces;

var rng: ICSPRNGProvider :=  Holon.CSPRNG.GetCSPRNGProvider;

Writeln(rng.GetFloat);
Writeln(rng.GetUInt64);
Writeln(rng.GetBase64); 
```

## The provider interface

```pascal
type 
  ICSPRNGProvider = interface
    // Generates a specified number of cryptographically secure random bytes.
    function GetBytes(const Count: Integer): TBytes;

    // Fills Count bytes of Buffer with random bytes (no allocation).
    procedure FillBytes(var Buffer; const Count: Integer);

    // Generates a cryptographically secure random unsigned 32-bit integer.
    function GetUInt32(const max: UInt32 = High(UInt32)): UInt32;

    // Generates a cryptographically secure random signed 32-bit integer in [min, max].
    function GetInt32(const min: Int32 = Low(Int32); const max: Int32 = High(Int32)): Int32;

    // Generates a cryptographically secure random signed 64-bit integer in [min, max].
    function GetInt64(const min: Int64 = Low(Int64); const max: Int64 = High(Int64)): Int64;

    // Generates a cryptographically secure random unsigned 64-bit integer.
    function GetUInt64(const max: UInt64 = High(UInt64)): UInt64;

    // Generates a cryptographically secure random float between 0 and 1
    function GetFloat: Double;

    // Generates a BASE64 encoded random string
    function GetBase64(const len: Integer = 1024): String;

    // Name of the underlying generator, e.g. 'ChaCha20 seeded from Windows BCryptGenRandom ...'
    function GetProvider: String;
  end;
```

Most of the functionality comes from the base implementation, with the platform specific implementation providing the **`FillBytes`** method. Every public type and method also carries an XML doc comment (`///`) in the source, so signatures, parameter meaning, and caveats show up in Code Insight/tooltips in the IDE, not just in this README.

All of these methods raise `ECSPRNGError` (declared in `Holon.CSPRNG.Interfaces.pas`, descends from `Exception`) rather than a bare `Exception` - both for a negative `Count`/`len`/`max` argument, and if the underlying platform API fails to produce random data. Catch `ECSPRNGError` specifically to distinguish CSPRNG failures from unrelated exceptions.

## How it works

`Holon.CSPRNG.GetCSPRNGProvider` (in `Holon.CSPRNG.pas`) picks a platform-specific `ICSPRNGProvider` implementation at **compile time**, using an `{$IF}/{$ELSEIF}` chain over conditional defines (`MSWINDOWS`, `MACOS`, `LINUX`, `POSIX`) — there's no runtime platform detection. The branches are mutually exclusive and ordered from most to least specific: Delphi defines `POSIX` for macOS, iOS, Linux, *and* Android, and `LINUX` for Linux64 in addition to `POSIX`, so `MACOS` and then `LINUX` are checked before the generic `POSIX` fallback (which is what Android actually falls through to) to make sure each platform gets its most specific provider.

`Holon.CSPRNG.Provider.Linux.pas`'s `TCSPRNGProviderLinux` descends from `Holon.CSPRNG.Provider.Posix.pas`'s `TCSPRNGProviderPosix` rather than being folded into the same unit with an inner `{$IFDEF LINUX}`: Linux and Android share the same `/dev/urandom` fallback behavior, but Linux additionally prefers `getrandom(2)`. Making that a subclass override (falling back to `inherited GetBytes` for the shared `/dev/urandom` path) keeps the Android/generic-POSIX unit free of any Linux-specific code, rather than mixing both platforms' logic into one class body.

`TCSPRNGProviderBase` (`Holon.CSPRNG.Provider.Base.pas`) implements every method in `ICSPRNGProvider` except `FillBytes`, which is `abstract`. Each platform unit (and each seedable algorithm) only has to implement `FillBytes`; everything else is built on top of it:

- `GetBytes` validates `Count`, allocates the array and calls `FillBytes`.
- The integer and float getters fill a local 4- or 8-byte buffer (no heap allocation per call) and assemble it as a little-endian integer.
- `GetUInt32` and `GetUInt64` reduce into `[0, max]` with **rejection sampling** (`TryReduceUInt32`/`TryReduceUInt64`): a draw that falls in the leftover, non-uniform region at the top of the range is discarded and redrawn, so the result is unbiased.
- `GetInt32` and `GetInt64` return `min + GetUInt32/GetUInt64(max - min)` using unsigned wraparound arithmetic, so they are unbiased too and work when the range spans zero. They can return negative numbers when `min` is negative (the default `min` is `Low(Int32)`/`Low(Int64)`). The full default range needs no reduction at all.
- `GetFloat` takes the top 53 bits of a random `UInt64` and multiplies by 2^-53, which gives every representable multiple of 2^-53 in `[0, 1)` with equal probability. It never returns 1.0.
- `GetBase64` requests `len` random bytes (this is a byte count, not the length of the resulting string) and Base64-encodes them.

Earlier versions reduced `GetUInt32`/`GetInt32`/`GetInt64` with a plain `mod`, which has a small bias toward low values, and divided by `High(UInt64)` in `GetFloat`, which could round up to exactly 1.0. Both are fixed.

## Platform providers / APIs used

* **Windows**
  * Unit: `Holon.CSPRNG.Provider.Windows.pas`
  * API: `BCryptGenRandom` (`bcrypt.dll`, Windows CNG) with the `BCRYPT_USE_SYSTEM_PREFERRED_RNG` flag
  * No algorithm provider handle to manage - `hAlgorithm` is `NULL` and Windows itself picks (and can change, across OS updates) its preferred RNG implementation, which is Microsoft's documented recommendation for callers with no specific reason to pin an algorithm. This is Microsoft's current recommended CSPRNG API, superseding the older, deprecated `CryptGenRandom`/`RtlGenRandom`.
* **Linux**
  * Unit: `Holon.CSPRNG.Provider.Linux.pas` (`TCSPRNGProviderLinux`, descends from `TCSPRNGProviderPosix`)
  * API:  `getrandom(2)` (via `libc.so.6`), falling back to the inherited `/dev/urandom` implementation
  * `getrandom(2)` (via `libc.so.6`), falling back to the inherited `/dev/urandom` implementation  `getrandom()` (Linux kernel 3.17+ / glibc 2.25+) is preferred over opening `/dev/urandom` directly: it blocks until the kernel's CSPRNG is actually seeded (avoiding a real, historically-exploited early-boot weakness class) and doesn't depend on `/dev` being mounted, so it keeps working in minimal containers/chroots. Falls back to `/dev/urandom` only if the syscall is unavailable (pre-3.17 kernels) or fails.
* Android
  * Unit: `Holon.CSPRNG.Provider.Posix.pas` (`TCSPRNGProviderPosix`)
  * API: Reads `/dev/urandom` via `TFileStream`
  * Shared with Linux only in the sense that `TCSPRNGProviderLinux` descends from this class for its fallback path; Android itself uses this base class directly, with no Linux-specific code compiled in (`{$IFDEF LINUX}` excludes it). Android sticks to `/dev/urandom` rather than `getrandom()`: Android's libc wrapper for the syscall only exists from API level 28 onward, while the kernel entropy pool is reliably seeded by `init`/zygote before any app process runs (unlike a generic early-boot Linux scenario), so `/dev/urandom` is both simpler and Android's own recommended approach for native code.
* **macOS** and **iOS**
  * Unit: `Holon.CSPRNG.Provider.Apple.pas` (`TCSPRNGProviderApple`)
  * API: `SecRandomCopyBytes` (Apple `Security` framework)
  * Both platforms share this unit because Delphi defines `MACOS` for both. This is Apple's documented, recommended CSPRNG API — preferred over reading `/dev/urandom` directly because it does no file I/O, can't be blocked by App Sandbox file-system entitlements, and never blocks.

## Assumptions and caveats

- **Providers always fill exactly the requested number of bytes, in one call, or raise.** A short read from the OS API (for example from `/dev/urandom`) raises `ECSPRNGError`; it is never returned as partial data.
- **Byte order is little-endian throughout.** The integer getters explicitly assemble bytes in little-endian order rather than doing a raw pointer cast, so results are the same on any byte order. This only matters if Delphi ever targets a big-endian platform, which none of its current platforms are.
- **`GetInt32`/`GetInt64` take both a `min` and a `max`, and can return negative numbers.** `min` defaults to the type's most negative value (`Low(Int32)`/`Low(Int64)`), so a no-argument call draws from the full signed range; `min` must be less than or equal to `max`, or `ECSPRNGError` is raised.
- **Windows**: assumes `bcrypt.dll` is present (which it has since *Windows Vista*) and exports `BCryptGenRandom`.
- **Linux**: assumes either the `getrandom` symbol is resolvable in `libc.so.6` at load time (true for any glibc from the last decade-plus) or `/dev/urandom` exists and is world-readable.
- **Android/macOS/iOS**: Android assumes `/dev/urandom` exists and is world-readable, which holds on every real device. macOS/iOS assume the Security framework's `SecRandomCopyBytes` is available, which it has been since macOS 10.7/iOS 2.0.

### Hardcoded algorithm/provider choices

None of these are configurable or overridable by a caller - each platform unit hardcodes exactly one underlying RNG source, chosen at compile time as described above:

- **Windows**: hardcoded to CNG's system-preferred RNG, via the `BCRYPT_USE_SYSTEM_PREFERRED_RNG` flag (`hAlgorithm = NULL`). There's no way to request a specific named algorithm (e.g. pinning to `'RNG'`/`BCRYPT_RNG_ALGORITHM` specifically, or to `BCRYPT_RNG_FIPS186_DSA_ALGORITHM`) - Windows' own choice of "preferred" implementation is trusted as-is.
- **Linux**: hardcoded to the `getrandom` symbol exported by `libc.so.6`, called with `flags = 0` (i.e. blocking, non-`GRND_RANDOM`, using `/dev/urandom`'s underlying CSPRNG rather than the legacy blocking `/dev/random` pool), falling back to reading `/dev/urandom` directly by path.
- **Android**: hardcoded to reading `/dev/urandom` by path; never uses `getrandom()` even where the OS supports it (API 28+).
- **macOS/iOS**: hardcoded to `SecRandomCopyBytes` with `kSecRandomDefault`; never uses `/dev/urandom`, `arc4random_buf`, or any other Apple RNG entry point.

`Holon.CSPRNG.GetCSPRNGProvider` always returns that one OS source. For a user-space generator, or a deterministic one for testing, use `Holon.CSPRNG.Algorithms` (next section).

## Seedable algorithms (ChaCha, ISAAC, ISAAC-64, HMAC_DRBG)

Besides the OS providers, the library has user-space generators that run either from a seed you supply (reproducible output) or from OS entropy. They implement the same `ICSPRNGProvider`, so every getter works on them, plus `ISeedableCSPRNG`.

[!TIP]
Rule of thumb: for bulk bytes the OS provider is excellent. For many small values, a seedable algorithm is about 5× faster per call.

```pascal
uses Holon.CSPRNG.Interfaces, Holon.CSPRNG.Algorithms;

// Entropy-seeded from the OS provider:
var rng := CreateCSPRNG(caChaCha20);
Writeln(rng.GetProvider); // 'ChaCha20 seeded from Windows BCryptGenRandom ...'

// Deterministic: the same seed always gives the same output.
var det := CreateDeterministicCSPRNG(caISAAC, TEncoding.UTF8.GetBytes('my seed'));
Writeln(det.GetUInt32);
det.Reseed;  // mixes in OS entropy; det.IsDeterministic is now False
```

```pascal
type
  ISeedableCSPRNG = interface(ICSPRNGProvider)
    procedure Reseed;                          // mix in fresh entropy from the OS provider
    procedure AddEntropy(const Data: TBytes);  // mix caller-supplied bytes into the state
    function GetIsDeterministic: Boolean;
    property IsDeterministic: Boolean read GetIsDeterministic;
  end;
```

| `TCSPRNGAlgorithm` | Class (unit) | Notes |
|---|---|---|
| `caSystem` | the OS provider (`Holon.CSPRNG`) | Default. Cannot be seeded. |
| `caChaCha20`, `caChaCha12`, `caChaCha8` | `TChaChaCSPRNG` (`Holon.CSPRNG.Algorithms.ChaCha`) | Fast-key-erasure ChaCha, ported from [ChaChaPascal](https://github.com/jimmckeeth/ChaChaPascal). |
| `caISAAC` | `TIsaacCSPRNG` (`Holon.CSPRNG.Algorithms.ISAAC`) | Bob Jenkins' ISAAC, 32-bit words. |
| `caISAAC64` | `TIsaac64CSPRNG` (`Holon.CSPRNG.Algorithms.ISAAC`) | Bob Jenkins' ISAAC-64, 64-bit words. |
| `caHmacDrbgSHA256`, `caHmacDrbgSHA512` | `THmacDrbgCSPRNG` (`Holon.CSPRNG.Algorithms.HMACDRBG`) | NIST SP 800-90A HMAC_DRBG with SHA-256 or SHA-512. The class also accepts SHA-224, SHA-384, SHA-512/224 and SHA-512/256. |

You can also create the classes directly: `TChaChaCSPRNG.Create(crChaCha20)`, `TIsaacCSPRNG.CreateDeterministic(Seed)`, `THmacDrbgCSPRNG.Create(skSHA256, Personalization)` and so on. The constructors take an optional `ICSPRNGProvider` to seed from instead of the OS provider. The `TCSPRNG` component has an `Algorithm` property that picks one of these at design time, and the CLI demo takes the algorithm name as its first argument.

**Common behavior** (`TSeededCSPRNGBase`, `Holon.CSPRNG.Algorithms.Base`):
- An entropy-seeded instance reseeds itself from its entropy source every `ReseedInterval` bytes (default 16 MiB, `0` turns it off). A deterministic instance never reseeds on its own, or its output would no longer be reproducible.
- On POSIX, a forked child reseeds before producing output, so parent and child never share a stream. The check costs one memory read per call: a `pthread_atfork` child handler bumps a process-wide fork counter that each instance compares with its own copy. Only if the handler can't be registered does it fall back to calling `getpid()` on every request; `ForkDetectionMethod` reports which is in use. Set `ForkDetection := False` to skip the check.
- `Reseed` and `AddEntropy` mix new material into the existing state; they never replace it. `Reseed` also clears `IsDeterministic`.
- The state is wiped on destroy.
- Instances are **not thread-safe**. Give each thread its own instance; `CreateCSPRNG` returns a new one on every call.

**ChaCha** (`TChaChaCSPRNG`): Bernstein's fast-key-erasure design, as used by OpenBSD's `arc4random`. Each refill generates 1 KiB of keystream, uses the first 32 bytes as the next key and hands out the rest, so a captured state never reveals earlier output (backtracking resistance). A 32-byte deterministic seed is used as the key directly and produces exactly the same bytes as ChaChaPascal's `TChaChaRandom.CreateDeterministic`. Seeds of any other length are mixed into a zero key. Note that **ChaCha's output depends on the sizes of the requests**, not only on the seed: requests larger than the buffer are generated directly from a fresh key. Reading the same seed in the same request sizes always reproduces the stream; reading it in different sizes does not.

**ISAAC / ISAAC-64** (`TIsaacCSPRNG`, `TIsaac64CSPRNG`): Jenkins' algorithms, transcribed from his `rand.c` and `isaac64.c`. The output order follows his `rand.h` consumer macro (the block produced by `randinit` first, then `randrsl[255]` down to `randrsl[0]`), each word little-endian. Because of that, output does **not** depend on request sizes: the same seed always gives the same byte stream. A deterministic seed of up to 1024 bytes (2048 for ISAAC-64) is loaded little-endian into `randrsl` and zero-padded; longer seeds are XOR-folded back into the start. Entropy seeding fills the full 8192-bit (16384-bit) seed. `AddEntropy`/`Reseed` XOR new material into the state and rerun `randinit`.

**HMAC_DRBG** (`THmacDrbgCSPRNG`): the HMAC-based DRBG of NIST SP 800-90A Rev. 1 (§10.1.2), on SHA-2 and HMAC implemented in the same unit (no RTL hashing; the RTL's `System.Hash` is used only by the tests, as an independent cross-check). SHA-256's compression function has two kernels: portable Pascal, and one on the x86 SHA extensions (SHA-NI), which is selected at startup when the CPU has them. On Win32 and Win64 the SHA-NI kernel is inline assembly and always available. On Linux64, whose compiler has no inline assembler, the same code (generated as C) comes from a static library, `libholonsha256ni.a`, and is **opt-in**. The library is not in the source tree: it is attached to the GitHub release [`libholonsha256ni-v1`](https://github.com/jimmckeeth/DelphiCSPRNG/releases/tag/libholonsha256ni-v1) (`python tools/fetch_native.py` downloads it and checks its SHA-256), or you can build it from `src/native/` with clang. Put it on the project's search path and define `HOLON_CSPRNG_SHANI_LINUX` for Linux64. Without the define, Linux64 uses the Pascal kernel and needs no library. Full download and build-from-scratch instructions are in [`src/native/README.md`](src/native/README.md). Both versions are generated by `tools/gen_sha256ni.py` from one description; don't edit them by hand. The mechanism (`HmacDrbgInstantiate`, `HmacDrbgReseed`, `HmacDrbgGenerate`) is public and follows the standard exactly. The generator maps onto it like this:
- Entropy seeding instantiates with 48 bytes from the entropy source (32 bytes of entropy input and a 16-byte nonce, for HMAC_DRBG's maximum 256-bit security strength) plus the optional personalization string passed to `Create`.
- A deterministic seed is the whole `seed_material` (entropy input ‖ nonce ‖ personalization string), so `CreateDeterministic(E + N + P)` is the standard's `Instantiate(E, N, P)`.
- `Reseed` and `AddEntropy` are the standard's Reseed, with the new bytes as the entropy input.
- Small reads are served from 1 KiB Generate requests, and bytes handed out are wiped from the buffer. Larger reads go straight into the caller's memory in requests of up to 64 KiB, the standard's per-request maximum. Every request ends with HMAC_DRBG's Update step, which replaces K and V, so a captured state does not reveal earlier output. Like ChaCha's, the output therefore depends on the request sizes as well as the seed.
- The limit of 2^48 requests between reseeds is enforced. Prediction resistance isn't offered as a mode, but calling `Reseed` before a read has the same effect.

HMAC_DRBG is slower than ChaCha or ISAAC (every 32 bytes of SHA-256 output cost two SHA-256 compressions); choose it when you want an SP 800-90A mechanism. On a CPU with SHA-NI, SHA-256 is the fast choice.

### Validation

- **ChaCha**: RFC 8439 §2.3.2 block test, the Strömbergson 8/12/20-round known-answer vectors and ChaChaPascal's cross-check streams, run against every kernel (Pascal and SSE2); ChaChaPascal's deterministic RNG vectors through `TChaChaCSPRNG`; and a randomized cross-check of every kernel against the block function (1–40 blocks, counter carries, in-place XOR).
- **ISAAC**: all 512 values of Jenkins' [`randvect.txt`](https://burtleburtle.net/bob/rand/randvect.txt) (zero seed) through the block function, and all 2560 values of `randseed.txt` (the `randtest.c` seed string) through `GetUInt32` and through `GetBytes` in odd chunk sizes.
- **ISAAC-64**: Jenkins publishes no vector file, so the project generated them by building his public-domain `isaac64.c` with clang (zero seed and the `randtest.c` seed, 512 and 2560 values). The same toolchain reproduces both published 32-bit files exactly. The vectors, C sources and driver are in [`docs/vectors/isaac64/`](docs/vectors/isaac64/).
- **HMAC_DRBG**: 384 vectors from NIST's CAVP response files (`HMAC_DRBG.rsp`, with and without reseed): every SHA-2 variant, with and without personalization and additional input, in [`tests/vectors/hmacdrbg/`](tests/vectors/hmacdrbg/). SHA-2 is checked against the FIPS 180-4 example digests and against the RTL's `THashSHA2` for every message length from 0 to 300 bytes, and HMAC against RFC 4231 and the RTL's HMAC with keys shorter and longer than a block. All of these, the NIST vectors included, run once with each SHA-256 kernel, and a randomized test compares the SHA-NI kernel with the Pascal one on 200 random states and 1–20 blocks.
- Every algorithm also runs the `Holon.ValidateRNG` suite on 1 Mbit of output, plus determinism, reseed and range tests (`Holon.CSPRNG.Tests.Seeded`).

The vectors are embedded in the tests as generated `.inc` files (`tools/gen_vectors.py`), so tests on remote targets need no data files. [`docs/validation.md`](docs/validation.md) has the full results: every test passing on Delphi 10.3, 11, 12 and 13 for both Win32 and Win64, and on Linux64 (Delphi 13, Fedora 45).

### Security and compliance notes

- **For FIPS 140 compliance, use the OS provider (`caSystem`).** Windows CNG, the Linux kernel and Apple's Security framework are the validated components. FIPS 140 validates a whole module, so no code in this library is FIPS-validated, HMAC_DRBG included.
- **HMAC_DRBG is an SP 800-90A mechanism; ChaCha and ISAAC are not.** If a design or policy calls for an SP 800-90A DRBG in user space, use `caHmacDrbgSHA256` or `caHmacDrbgSHA512`; this implementation matches NIST's CAVP known-answer vectors, which is the same check a validation lab starts with, but it has not been through validation. Its security also depends on its entropy source: seeded from the OS provider it inherits that provider's entropy.
- ChaCha20 is a well-studied stream cipher (RFC 8439) and the fast-key-erasure construction is the one OpenBSD, FreeBSD and Linux use for their own CSPRNGs. ChaCha12 and ChaCha8 trade security margin for speed; ChaCha20 is the conservative choice.
- ISAAC has no known practical break, but it was never standardized and has received far less analysis than ChaCha. It has no backtracking resistance between reseeds: anyone who captures the state can reconstruct output since the last reseed. Aumasson (2006) described classes of weak states, which a full random seed avoids with overwhelming probability. Prefer ChaCha20 unless you need ISAAC specifically (compatibility, reproducing old output).
- A deterministic instance is only as unpredictable as its seed. Use deterministic mode for tests, simulations and reproducible streams, not for keys.

### Performance

Delphi 13, Release build, AMD Ryzen 5 3600, best of 7 runs of `demo/bench`. The benchmark reports the CPU it ran on (via `System.GetCPUID`). Full tables and raw output: [`docs/benchmarks.md`](docs/benchmarks.md).

| | Win32 | Win64 |
|---|---|---|
| ChaCha20 kernel, Pascal → SSE2 | 236 → 912 MB/s | 218 → 1,146 MB/s |
| ChaCha8 kernel, Pascal → SSE2 | 517 → 1,931 MB/s | 515 → 2,383 MB/s |
| ISAAC / ISAAC-64 block function | 1,561 / 1,146 MB/s | 1,599 / 3,192 MB/s |
| `FillBytes(64 KiB)`: ChaCha20 / ISAAC / System | 941 / 1,152 / 2,424 MB/s | 1,149 / 1,156 / 4,145 MB/s |
| `GetUInt32`: user-space generators / System | 13–26 / ~230 ns | 14–16 / 65 ns |

The user-space generators mainly pay off for many small requests on Windows, where they avoid an OS call each time. On Linux (Delphi 13, Intel i7-1370P) they win both ways: bulk generation beats `getrandom` (ISAAC-64 2,498 vs 656 MB/s) and `GetUInt32` takes 11–16 ns against 16.6 ns. Small requests used to take about 88 ns there, because the fork check made a `getpid()` system call on every request; it now uses `pthread_atfork` (see [`docs/benchmarks.md`](docs/benchmarks.md#delphi-13-linux64)).

**HMAC_DRBG and SHA-NI.** With the SHA-NI kernel, SHA-256 hashes at about 1,830 MB/s against 170 MB/s in Pascal, and HMAC_DRBG with SHA-256 runs at 174 MB/s (Win32) and 191 MB/s (Win64), up from 38 and about 30 MB/s with the Pascal kernel. SHA-512 has no such kernel: 50 MB/s on Win64 and only 13 MB/s on Win32, which has to emulate 64-bit arithmetic. On Linux64 (the i7-1370P machine), where the kernel comes from the static library `libholonsha256ni.a`, HMAC_DRBG runs at 257 MB/s with SHA-256 (73 MB/s with the Pascal kernel) and 111 MB/s with SHA-512. See [`docs/benchmarks.md`](docs/benchmarks.md#hmac_drbg).

**SSE2 ChaCha kernel.** On Win32 and Win64 an SSE2 kernel computes four ChaCha blocks at once (one per 32-bit lane) and is selected at startup when the CPU supports SSE2 (always on x64; checked with CPUID on x86). It is 3.1–3.9× faster than the Pascal kernel on Win32 and 4.6–5.3× faster on Win64. The assembly is generated by `tools/gen_sse2.py` (shared with ChaChaPascal's `Holon.ChaCha.SSE2`) into `Holon.CSPRNG.Algorithms.ChaCha.SSE2.inc`; don't edit that file by hand. Delphi's LLVM-based Linux, Android and Apple compilers have no inline assembler, so those targets use the Pascal kernel. Define `HOLON_CSPRNG_PUREPASCAL` to compile it out.

**No ISAAC assembly.** Hand-written x86/x64 assembly for ISAAC and ISAAC-64 was written, verified and benchmarked, and was slower or within noise of the Pascal version (ISAAC on Win64: 1,588 vs 1,656 MB/s), so it was removed. ISAAC is bound by latency: every step loads a word whose address depends on the previous step's result. See [`docs/benchmarks.md`](docs/benchmarks.md#isaac-assembly-measured-and-removed).

## License

AGPL-3.0-or-later; see [`LICENSE`](LICENSE). ChaCha is ported from ChaChaPascal (same author and license). ISAAC and ISAAC-64 were placed in the public domain by Bob Jenkins. SHA-2, HMAC and HMAC_DRBG were written for this project from FIPS 180-4, FIPS 198-1 and SP 800-90A; the CAVP test vectors are NIST's.

## Holon.ValidateRNG

`Holon.ValidateRNG.pas` implements 7 of the 15 statistical tests in [NIST SP 800-22 Rev 1a](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-22r1a.pdf) ("A Statistical Test Suite for Random and Pseudorandom Number Generators for Cryptographic Applications"): **Frequency (Monobit)**, **Frequency within a Block**, **Runs**, **Longest Run of Ones in a Block**, **Binary Matrix Rank**, **Cumulative Sums (Cusum)**, and **Approximate Entropy**. This is a separate, optional unit with no back-reference from `Holon.CSPRNG`.

```Delphi
uses Holon.CSPRNG, Holon.CSPRNG.Interfaces, Holon.ValidateRNG;

var Results := TRandomnessTests.RunSuite(Holon.CSPRNG.GetCSPRNGProvider, 40000); // 40,000 bits
for var R in Results do
  Writeln(R.TestName, ': p=', R.PValue:0:6, ' ', BoolToStr(R.Passed, True));
```

Each test returns a `TRandomnessTestResult` (`TestName`, `PValue`, `Passed`, and a `Detail` string with the key intermediate statistic). `Passed` uses NIST's standard significance level, α=0.01 - a P-value below that indicates the sequence is very unlikely to be random. `RunSuite` runs all 7 with sensible defaults and never raises for a too-short input: a test whose minimum-length requirement isn't met gets `PValue=-1` and a `Detail` explaining it was skipped, rather than aborting the whole suite.

**Every formula was verified against NIST's own worked examples**, extracted from the source PDF's text (not transcribed from memory - see `docs/rng-validate-plan.md` for how) and matched exactly, not just approximately. That process caught three real bugs along the way, including one Approximate Entropy degrees-of-freedom error that was off by a full power of two - also documented in `docs/rng-validate-plan.md`.

**The other 8 NIST tests are deliberately not implemented** - Discrete Fourier Transform/Spectral, Non-overlapping and Overlapping Template Matching, Maurer's Universal, Serial, Linear Complexity, Random Excursions, and Random Excursions Variant each need substantially higher-risk machinery (an FFT, a template-matching state machine, Berlekamp-Massey synthesis, or full random-walk cycle enumeration) where a subtle bug is much easier to introduce and much harder to catch without exact reference vectors. `LongestRunOfOnes` similarly only supports NIST's smallest size regime (`128 <= BitCount < 6272`); the two larger regimes NIST defines for bigger inputs aren't implemented. See `docs/rng-validate-plan.md` for the full landscape and why TestU01, Dieharder, and ISO/IEC 18031 weren't used instead.

As with everything else in this library: **passing this suite indicates statistical quality, not cryptographic security** - a well-built non-cryptographic PRNG can pass these same tests. Don't use passing results here as evidence of unpredictability; that's what the CSPRNG/OS-level guarantees documented above are for.

## Known limitations

- Supported compilers: Delphi 10.3 Rio and later (the code uses inline variables). FPC is not supported.
- Only Win32, Win64, Android64, and Linux64 have actually been built and run. macOS/iOS now compile against the same logic Windows/Linux/Android use and call Apple's documented API, but haven't been verified on real Apple hardware/toolchain — feedback and PRs especially welcome there.

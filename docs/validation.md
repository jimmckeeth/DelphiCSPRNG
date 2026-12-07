# Validation

What was checked, against what, and the results. The raw output of each run is
in [`results/`](results/).

## Summary

| Check | Result |
|---|---|
| DUnitX suite, Delphi 10.3 / 11 / 12 / 13 × Win32 / Win64 | **108/108 passed** on all 8 combinations, with the SHA-NI SHA-256 kernel active ([`results/test-matrix.txt`](results/test-matrix.txt)) |
| DUnitX suite, Delphi 13 Win64 with `HOLON_CSPRNG_PUREPASCAL` (no SSE2 kernel compiled in) | **92/92 passed** (before the 3 fork tests were added) |
| DUnitX suite, Delphi 10.4 | not run: not installed on the test machine |
| DUnitX suite, Delphi 13 Linux64 (Fedora 45, run on the PAServer host) | **108/108 passed**, with the SHA-NI SHA-256 kernel linked from `libholonsha256ni.a` and active, including the HMAC_DRBG CAVP vectors and the tests that really `fork()` ([below](#linux64)) |
| ChaChaPascal suite with the SSE2 kernel, FPC 3.2.2 i386 and x86_64, Delphi 10.2 and 13 Win32/Win64 | **10,059 checks passed, 0 failed** in every build |
| `Holon.ValidateRNG` (NIST SP 800-22 subset) on every algorithm | all tests pass ([`results/validaterng-Win64.txt`](results/validaterng-Win64.txt)) |

## Known-answer vectors

The vectors are embedded in the tests as generated include files
(`tools/gen_vectors.py` → `tests/vectors/ChaChaVectors.inc`, `ISAACVectors.inc`),
so the test runner needs no data files on any target.

### ISAAC (32-bit)

| Vector | Source | Checked through | Result |
|---|---|---|---|
| `randvect.txt`: zero seed, 512 values | Bob Jenkins, <https://burtleburtle.net/bob/rand/randvect.txt> | `IsaacInit` + `IsaacBlock` | 512/512 match |
| `randseed.txt`: `randtest.c` seed, 2560 values in `rand()` order | Bob Jenkins, <https://burtleburtle.net/bob/rand/randseed.txt> | `TIsaacCSPRNG.GetUInt32`, and `GetBytes` in odd chunk sizes (1, 3, 5, 1000, 7, 2, 4096, 13) | 2560/2560 match, both ways |

### ISAAC-64

Jenkins publishes no ISAAC-64 vectors, so they were generated from his
`isaac64.c` with a small driver. The vectors, the C sources and how they were
made are in [`vectors/isaac64/`](vectors/isaac64/). The toolchain was first
confirmed to reproduce both published 32-bit files exactly.

| Vector | Checked through | Result |
|---|---|---|
| `isaac64_zero.txt`: zero seed, 512 values | `Isaac64Init` + `Isaac64Block` | 512/512 match |
| `isaac64_text.txt`: `randtest.c` seed, 2560 values in `rand()` order | `TIsaac64CSPRNG.GetUInt64`, and `GetBytes` in odd chunk sizes | 2560/2560 match, both ways |

### ChaCha

| Vector | Source | Checked through |
|---|---|---|
| RFC 8439 §2.3.2 block function | RFC 8439 | `ChaChaBlockWords` |
| RFC 8439 §2.4.2 and appendix A keystreams, Strömbergson 8/12/20-round vectors | ChaChaPascal `tests/vectors/kat_chacha.txt` | every registered kernel (Pascal and SSE2) |
| Cross-check streams (lengths up to 300 bytes) | ChaChaPascal's independent Python reference, itself checked against PyCryptodome | every registered kernel |
| Fast-key-erasure RNG streams | ChaChaPascal's Python reference | `TChaChaCSPRNG.CreateDeterministic` with the active kernel (SSE2 on Windows) |

Total: 137 stream vectors and 13 RNG vectors, all passing.

### HMAC_DRBG, SHA-2 and HMAC

| Vector | Source | Checked through | Result |
|---|---|---|---|
| 192 `HMAC_DRBG.rsp` cases from `drbgvectors_pr_false.zip` (with reseed) and 192 from `drbgvectors_no_reseed.zip` | NIST CAVP, CAVS 14.3 ([`tests/vectors/hmacdrbg/`](../tests/vectors/hmacdrbg/)) | `HmacDrbgInstantiate`, `HmacDrbgReseed`, `HmacDrbgGenerate` | 384/384 match |
| FIPS 180-4 example digests of `""`, `"abc"` and the 448- and 896-bit messages | FIPS 180-4 / NIST CSRC examples | `SHA2Bytes`, all six SHA-2 variants | match |
| Every message length from 0 to 300 bytes, whole and in random pieces | RTL `THashSHA2` (independent implementation) | `SHA2Bytes`, `SHA2Update` | match, all six variants |
| RFC 4231 test case 2 | RFC 4231 | `HMACBytes` (SHA-224/256/384/512) | match |
| 100 random keys (0 to 297 bytes, so below, at and above the block size) per variant | RTL `THashSHA2.GetHMACAsBytes` | `HMACBytes` | match, all six variants |

The CAVP subset keeps every SHA-2 section of NIST's response files (all entropy
lengths, with and without personalization string and additional input) and the
first two cases of each; SHA-1 is left out because the library does not offer it.
The test follows the CAVP procedure: instantiate, reseed (in the `pr_false` file),
generate once and discard, generate again and compare. An independent Python
implementation over `hashlib` reproduced all 384 cases too, as a check on the
procedure. Further tests check that `THmacDrbgCSPRNG`'s output is exactly the
DRBG's 1 KiB and 64 KiB Generate requests, that entropy seeding uses entropy
input, nonce and personalization string as documented, that `AddEntropy` is a
Reseed, and that the 64 KiB request limit and the 2^48 reseed limit are enforced.

### SHA-NI kernel cross-check

The SHA-256 compression function has a Pascal kernel and a SHA-NI kernel (inline
assembly on Win32/Win64, a static library built from generated C on Linux64).
`SHA256Kernels_Agree` compares every registered kernel with the Pascal one on 200
random chaining states and 1 to 20 blocks per call, and the FIPS 180-4, RTL,
RFC 4231 and CAVP tests above run once per kernel. `SHA256_SHANIActiveWhenAvailable`
checks that the SHA-NI kernel is registered and active exactly when the CPU
reports SHA-NI, SSSE3 and SSE4.1 (on Linux64 it also proves the library linked).
Before any Delphi code existed, the generated C was compiled natively and checked
against Python's `hashlib` on messages of 0 to 1000 bytes.

## SSE2 kernel cross-check

Beyond the fixed vectors, `KernelsAgree_RandomStates` (DelphiCSPRNG) and
`TestKernelsAgree` (ChaChaPascal) run 200 random states through every kernel and
compare against the raw block function one block at a time:

- 1 to 40 blocks per call, so the four-block SSE2 path and its 1–3 block Pascal
  tail both run, in every alignment of the two;
- a quarter of the states sit just below a 32-bit counter carry, to test the
  carry into word 13 across lanes;
- 8, 12 and 20 rounds;
- keystream mode, XOR mode and in-place XOR (input = output);
- the counter left in the state afterwards must match the reference.

ChaChaPascal ran its full suite (RFC, XChaCha, Wycheproof AEAD, RNG vectors and
the cross-check) against the SSE2 kernel in these builds, all 10,059 checks
passing:

| Build | Active kernel | Result |
|---|---|---|
| FPC 3.2.2 i386 `-O3` | SSE2 | 10,059 passed |
| FPC 3.2.2 x86_64 `-O3` | SSE2 | 10,059 passed |
| FPC i386 `-dHOLON_CHACHA_PORTABLE` | SSE2 | 10,059 passed |
| FPC i386 `-dHOLON_CHACHA_PUREPASCAL` | Pascal | 7,140 passed (no SSE2 kernel to test) |
| FPC i386 `-gh -gl` (heap trace) | SSE2 | 10,059 passed, 0 unfreed memory blocks |
| Delphi 13 Win32 / Win64 Release | SSE2 | 10,059 passed each |
| Delphi 10.2 Win32 / Win64 Release | SSE2 | 10,059 passed each |

A first version of the generator had a register-spilling bug: a scratch copy of
a state word could go stale between double rounds. It only affected calls of four
or more blocks, and these tests caught it immediately (986 failures) before it
was fixed.

## ISAAC assembly cross-check (historical)

While the ISAAC assembly kernels existed, a test compared them with the Pascal
kernels on 200 random states × 4 blocks, and they agreed. They were removed
because they were not faster (see [benchmarks.md](benchmarks.md#isaac-assembly-measured-and-removed)),
so that test was removed with them.

## Statistical tests

The DUnitX suite runs `TRandomnessTests.RunSuite` on 1 Mbit of output from every
algorithm and requires p ≥ 0.0001 on every test that runs. The CLI demo
(`Holon.CSPRNG.demo.cli <algorithm>`) runs the same suite on 40,000 bits; the
output for all eight generators is in
[`results/validaterng-Win64.txt`](results/validaterng-Win64.txt), with every
test passing at NIST's α = 0.01. (Longest Run of Ones is skipped at that length
by design.)

Passing these tests shows the output is statistically uniform. It says nothing
about cryptographic strength, which rests on the algorithms themselves (see the
README's security notes).

## Fork detection

Three tests cover fork safety. On POSIX they really fork:

- `ForkedChild_GetsDifferentStream`: for every algorithm, an entropy-seeded
  generator is created, the process forks, and the child writes its next 32 bytes
  to a pipe. The parent's next 32 bytes must differ from the child's.
- `ForkDetectionOff_ChildRepeatsParent`: the control. With `ForkDetection := False`,
  parent and child must produce identical bytes. This proves the copied state
  really would repeat, so the previous test means something.
- `ForkDetection_Method`: `ForkDetectionMethod` must report `by pthread_atfork`
  on POSIX (the fast path, not the `getpid` fallback).

On Windows there is no `fork()`, so the first two pass trivially there.

## Other behavior covered by the suite

- Determinism: the same seed gives the same bytes; different seeds differ.
- `Reseed` and `AddEntropy` change the stream, and `Reseed` clears `IsDeterministic`.
- The reseed interval pulls fresh entropy after the configured number of bytes
  (counted with a stub entropy source).
- ISAAC output does not depend on request sizes (1-byte reads equal a bulk read).
- Every getter stays in range; `GetFloat` stays below 1.0 even for an all-ones
  draw; `GetUInt32`/`GetUInt64` rejection sampling (`TryReduceUInt32`/`TryReduceUInt64`).
- Long seeds are folded in, so bytes past the seed block still change the output.

## Linux64

The test runner (`bin/Linux64/Debug/Holon.CSPRNG.Tests`) and the benchmark
(`bin/Linux64/Release/Holon.CSPRNG.Bench`) were built with Delphi 13, copied to the
PAServer host (profile `framework`) with `paclient --put`, and run there:
Fedora Linux 45, kernel 7.3.6, Intel Core i7-1370P. **All 108 tests passed**,
including every ISAAC, ISAAC-64 and ChaCha vector, the 384 HMAC_DRBG CAVP vectors
and the SHA-2/HMAC cross-checks against the RTL (each run with both the Pascal and
the SHA-NI SHA-256 kernel), the kernel cross-checks, the
statistical tests and the fork tests, which only really fork there: with
`pthread_atfork` detection every algorithm's child produced a different stream
from its parent, and with detection off the child repeated the parent. The CPU
has SHA-NI, so `SHA256_SHANIActiveWhenAvailable` also confirms that the static
library linked and its kernel is the active one. (A build before the SHA-NI kernel
passed 106/106, one before HMAC_DRBG was added passed 95/95, and one before the fork
tests and the `pthread_atfork` change passed 92/92.) Benchmark results are in [benchmarks.md](benchmarks.md#delphi-13-linux64).

On Linux the Pascal ChaCha kernel is used (Delphi's LLVM-based Linux compiler has
no inline assembler; `SSE2KernelActiveOnWindows` checks that only Pascal is
registered there), the SHA-NI SHA-256 kernel comes from `libholonsha256ni.a`,
and `getrandom(2)` is the OS provider.

# Benchmarks

All numbers are best-of-7 runs of `demo/bench` (Release build). The Windows
figures come from one machine and the Linux figures from another, so compare
within a platform, not across them.

- **CPU:** AMD Ryzen 5 3600 6-Core Processor (AuthenticAMD, family 23 model 113,
  Zen 2), 6 logical processors. Features: SSE2 SSSE3 SSE4.1 AVX AVX2 AES-NI SHA
  RDRAND RDSEED.
- **OS:** Windows 11 25H2 (build 26200), 64-bit.
- **Compiler:** Delphi 13 (37.0).

The benchmark prints this header itself: it reads the CPU details with
`System.GetCPUID` (vendor, brand string, family/model/stepping, instruction set
features). The raw output is in [`results/`](results/).

## Delphi 13, Win32 and Win64

Raw output: [`results/bench-Win32-delphi37.txt`](results/bench-Win32-delphi37.txt),
[`results/bench-Win64-delphi37.txt`](results/bench-Win64-delphi37.txt).

### Block functions (MB/s)

| | Win32 | Win64 |
|---|---:|---:|
| ISAAC block | 1,561 | 1,599 |
| ISAAC-64 block | 1,146–1,270 | 3,192 |
| ChaCha20, Pascal kernel | 236–246 | 218 |
| ChaCha20, **SSE2 kernel** | **905–912** | **1,146** |
| ChaCha12, Pascal kernel | 382–388 | 350 |
| ChaCha12, **SSE2 kernel** | **1,207–1,391** | **1,761** |
| ChaCha8, Pascal kernel | 517–524 | 515 |
| ChaCha8, **SSE2 kernel** | **1,766–1,931** | **2,383** |

Ranges are the spread between two full runs.

### Generators through `ICSPRNGProvider` (entropy-seeded)

| | Win32 FillBytes(64 KiB) | Win32 GetUInt32 | Win64 FillBytes(64 KiB) | Win64 GetUInt32 |
|---|---:|---:|---:|---:|
| System (BCryptGenRandom) | 2,424 MB/s | 223–248 ns | 4,145 MB/s | 65 ns |
| ChaCha20 | 941 MB/s | 15 ns | 1,149 MB/s | 16 ns |
| ChaCha12 | 1,473 MB/s | 14–22 ns | 1,836 MB/s | 15 ns |
| ChaCha8 | 2,080 MB/s | 13–19 ns | 2,602 MB/s | 14 ns |
| ISAAC | 1,152 MB/s | 14 ns | 1,156 MB/s | 15 ns |
| ISAAC-64 | 1,047 MB/s | 20–26 ns | 2,235 MB/s | 15 ns |

`GetUInt32` times are per call and are dominated by call overhead for the
user-space generators; they are 4–16 times cheaper than a call into the OS.
For bulk data, Windows' own generator is already fast.

### HMAC_DRBG

With the SHA-NI SHA-256 kernel (Delphi 13, Release, best of 7; raw output:
[`results/bench-Win32-delphi37-shani.txt`](results/bench-Win32-delphi37-shani.txt),
[`results/bench-Win64-delphi37-shani.txt`](results/bench-Win64-delphi37-shani.txt)):

| | Win32 | Win64 |
|---|---:|---:|
| SHA-256 hash, Pascal kernel | 176 MB/s | 169 MB/s |
| SHA-256 hash, **SHA-NI kernel** | **1,825 MB/s** | **1,831 MB/s** |
| SHA-512 hash, Pascal | 60 MB/s | 258 MB/s |
| HMAC_DRBG SHA-256, `FillBytes(64 KiB)` | 174 MB/s | 191 MB/s |
| HMAC_DRBG SHA-256, `GetUInt32` | 40 ns | 33 ns |
| HMAC_DRBG SHA-512, `FillBytes(64 KiB)` | 13 MB/s | 50 MB/s |

The SHA-NI kernel hashes about 11 times faster than the Pascal one, and HMAC_DRBG
with SHA-256 became 5–6 times faster. It no longer reaches a quarter of the hash
speed (about 450 MB/s): with the compression this cheap, the HMAC bookkeeping
around it (copying the precomputed hash states, padding, and a call per 64-byte
block) is now a large part of the cost. SHA-512 is unchanged; this CPU has no
SHA-512 instructions.

The figures below are from before the SHA-NI kernel existed, when the Pascal
kernel was the only one. They were measured in a later run of the same build on the same machine, while it was
busier (the other generators came out up to 25% below the table above), so only
the HMAC_DRBG rows are quoted from it. Raw output:
[`results/bench-Win32-delphi37-hmacdrbg.txt`](results/bench-Win32-delphi37-hmacdrbg.txt),
[`results/bench-Win64-delphi37-hmacdrbg.txt`](results/bench-Win64-delphi37-hmacdrbg.txt).

| | Win32 FillBytes(64 KiB) | Win32 GetUInt32 | Win64 FillBytes(64 KiB) | Win64 GetUInt32 |
|---|---:|---:|---:|---:|
| HMAC_DRBG, SHA-256 | 38 MB/s | 113 ns | 28–32 MB/s | 129–140 ns |
| HMAC_DRBG, SHA-512 | 12 MB/s | 359 ns | 45–50 MB/s | 95–111 ns |

HMAC_DRBG is bound by the SHA-2 compression function: each 32 bytes of SHA-256
output is one HMAC, two compressions over 128 bytes in all, so the generator can
run at most a quarter as fast as plain hashing. A separate micro-benchmark of the
same build (32 MiB hashed, best of 5) confirms it:

| | Win32 | Win64 |
|---|---:|---:|
| SHA-256, this library | 148 MB/s | 148 MB/s |
| SHA-256, RTL `THashSHA2` | 154 MB/s | 116 MB/s |
| HMAC_DRBG SHA-256, 64 KiB requests | 43 MB/s | 37 MB/s |
| SHA-512, this library | 57 MB/s | 183 MB/s |
| SHA-512, RTL `THashSHA2` | 37 MB/s | 194 MB/s |
| HMAC_DRBG SHA-512, 64 KiB requests | 14 MB/s | 57 MB/s |

The Pascal SHA-2 is on par with the RTL's, and the HMAC and DRBG bookkeeping costs
almost nothing on top of the compression calls. SHA-512 works on 64-bit words,
which Win32 has to emulate with pairs of 32-bit operations, hence its slow Win32
figure; prefer SHA-256 on 32-bit targets and SHA-512 on 64-bit ones. The CPU
here has SHA extensions (SHA-NI), which could make SHA-256 several times faster,
but no assembly kernel for them exists yet.

## SSE2 ChaCha kernel

The SSE2 kernel (`ChaChaBlocksSSE2`, shared with ChaChaPascal's
`Holon.ChaCha.SSE2`) runs four blocks at once, one per 32-bit lane of the xmm
registers. Its assembly is generated by `tools/gen_sse2.py` for both x86 and x64.
Compared with the Pascal kernel in the same build:

| Kernel speed-up | Win32 | Win64 |
|---|---:|---:|
| ChaCha20 | 3.7–3.9× | 5.3× |
| ChaCha12 | 3.1–3.6× | 5.0× |
| ChaCha8 | 3.4–3.7× | 4.6× |

x86 has only 8 xmm registers, so the generator spills some state words to memory
(50 loads/stores per double round against 20 on x64), which is why the Win32
gain is smaller. It is selected automatically when the CPU has SSE2 (always on
x64; CPUID on x86) and is compiled only for Delphi's Windows compilers, since the
LLVM-based Linux, Android and macOS/iOS compilers have no inline assembler.

The same kernel in ChaChaPascal, built with FPC 3.2.2 `-O3` (16 KiB buffers,
that project's own benchmark, MB/s):

| | i386 Pascal | i386 SSE2 | x86_64 Pascal | x86_64 SSE2 |
|---|---:|---:|---:|---:|
| ChaCha8 | 473 | 1,530 | 576 | 1,962 |
| ChaCha12 | 334 | 1,107 | 447 | 1,329 |
| ChaCha20 | 226 | 786 | 301 | 950 |
| ChaCha20-Poly1305 seal | 198 | 363 | 269 | 541 |
| `TChaChaRandom.GetBytes` | 308 | 784 | 334 | 911 |

## ISAAC assembly: measured and removed

Hand-written x86 and x64 assembly for the ISAAC block function and x64 assembly
for ISAAC-64 were written, verified against Jenkins' vectors and the Pascal
kernel, and benchmarked against the Pascal version (Delphi 13, Release, best
of 7, MB/s):

| | Pascal | Assembly |
|---|---:|---:|
| ISAAC, Win32 | 1,534 | 1,379 (slower) |
| ISAAC, Win64 | 1,656 | 1,588 (slower) |
| ISAAC-64, Win64 | 3,019 | 3,177 (+5%, within run-to-run noise) |

The rule for this project is to keep assembly only where it is clearly faster,
so it was removed. ISAAC is bound by latency, not throughput: each step loads a
word whose address depends on the previous step's result (about 9 cycles per
step on this CPU), so no instruction scheduling can hide it, and Delphi's code
for the Pascal version already keeps the whole loop in registers. The four
blocks of ChaCha, in contrast, are independent, which is what SIMD exploits.

## Delphi 13, Linux64

A different machine: 13th Gen Intel Core i7-1370P (GenuineIntel, family 6 model
186), 20 logical processors, Fedora Linux 45, kernel 7.3.6. Raw output:
[`results/bench-Linux64-delphi37-shani.txt`](results/bench-Linux64-delphi37-shani.txt)
(latest, with the SHA-NI kernel) and
[`results/bench-Linux64-delphi37.txt`](results/bench-Linux64-delphi37.txt) (the
run before it).

| | MB/s |
|---|---:|
| ISAAC block | 1,442 |
| ISAAC-64 block | 2,884 |
| ChaCha20 / ChaCha12 / ChaCha8, Pascal kernel | 684 / 1,096 / 1,547 |
| SHA-256 hash, Pascal kernel | 323 |
| SHA-256 hash, **SHA-NI kernel** (`libholonsha256ni.a`) | **1,753** |
| SHA-512 hash, Pascal | 482 |

| Generator | FillBytes(64 KiB) | GetUInt32 | GetUInt32 before the fork-check fix |
|---|---:|---:|---:|
| System (`getrandom`) | 656 MB/s | 16.7 ns | 16.7 ns |
| ChaCha20 | 684 MB/s | 17.1 ns | 91 ns |
| ChaCha12 | 1,094 MB/s | 14.9 ns | 89 ns |
| ChaCha8 | 1,558 MB/s | 14.0 ns | 88 ns |
| ISAAC | 1,259 MB/s | 10.9 ns | 87 ns |
| ISAAC-64 | 2,513 MB/s | 11.7 ns | 88 ns |
| HMAC_DRBG, SHA-256 (SHA-NI) | **257 MB/s** (73 with Pascal SHA-256) | 27.3 ns (68 with Pascal) | (not yet added) |
| HMAC_DRBG, SHA-512 | 111 MB/s | 51.2 ns | (not yet added) |

Observations:

- **Only the Pascal ChaCha kernel runs** (Delphi's LLVM-based Linux compiler has
  no inline assembler). Even so, on this CPU it runs at 684 MB/s for ChaCha20,
  faster than the Pascal kernel on the Windows machine. LLVM's optimizer and the
  newer CPU both contribute; the two cannot be separated with different hardware.
- **Bulk generation:** every user-space generator matches or beats `getrandom`
  for 64 KiB requests, and ISAAC-64 and ChaCha8 are 2.3–3.8× faster than it.
- **Small requests:** the first Linux run measured about 88 ns per `GetUInt32`,
  slower than `getrandom`'s 17 ns and the opposite of Windows. The cost was the
  fork check: on POSIX, `TSeededCSPRNGBase.FillBytes` called `getpid()` on every
  request so a forked child would reseed before producing output, and glibc has
  not cached the PID since version 2.25, so each call was a real system call.
  A `pthread_atfork` child handler now bumps a process-wide fork counter, and each
  request only compares that counter with the instance's copy (one memory read).
  With that change the same calls take 11–16 ns, now slightly faster than
  `getrandom` (the benchmark prints `Fork: detection by pthread_atfork`).
  `getpid()` per call remains only as a fallback if the handler cannot be
  registered.
- **HMAC_DRBG with SHA-256 runs at 257 MB/s with the SHA-NI kernel**, 3.5× the
  73 MB/s it reached with the Pascal kernel, and `GetUInt32` drops from 68 to
  27 ns. Delphi's Linux compiler has no inline assembler, so the kernel is the
  generated C in `src/native/`, built by clang into the static library
  `libholonsha256ni.a` that the unit links (the RTL links `libpcre_PIC.a` the same
  way). The library checks the CPU itself and the Pascal kernel is used where
  SHA-NI is missing. SHA-256 hashing goes from 323 to 1,753 MB/s, so, as on
  Windows, the DRBG is now limited by the HMAC bookkeeping around each hash rather
  than by the hash.
- **The Pascal SHA-2 is about twice as fast here as on the Windows machine**
  (323 vs 169 MB/s for SHA-256, 482 MB/s for SHA-512). As with ChaCha, LLVM's code
  generation and the newer CPU both contribute. HMAC_DRBG with SHA-512, which has
  no SHA-NI kernel, runs at 111 MB/s.

## Reproducing

```
DelphiBuildDPROJ.ps1 -ProjectFile demo\bench\Holon.CSPRNG.Bench.dproj -Config Release -Platform Win64
bin\Win64\Release\Holon.CSPRNG.Bench.exe          # --quick for a shorter run
```

# ISAAC-64 reference vectors

Bob Jenkins publishes test output for 32-bit ISAAC (`randvect.txt`, `randseed.txt`)
but none for ISAAC-64. These files fill that gap. They were produced by compiling
Jenkins' public-domain `isaac64.c` unmodified, with a small driver, and are the
vectors `TIsaac64CSPRNG` is tested against (the test suite reads the copies in
`tests/vectors/isaac/` through the generated `tests/vectors/ISAACVectors.inc`).

| File | Contents |
| --- | --- |
| `isaac64_zero.txt` | All-zero seed, `randinit(TRUE)`, then two more `isaac64()` blocks printed in index order: 512 values, 4 per line. This is exactly what `isaac64.c`'s own `main` prints. |
| `isaac64_text.txt` | The seed string from Jenkins' `randtest.c` (`This is <i>not</i> the right mytext.`) copied into `randrsl[]` as little-endian bytes, `randinit(TRUE)`, then 2560 values read with the `rand()` macro, which hands out each block from `randrsl[255]` down to `randrsl[0]`, starting with the block `randinit` produced. This is the ISAAC-64 counterpart of `randseed.txt`. |
| `isaac64.c`, `isaac64.h`, `standard.h` | Jenkins' sources, unmodified, from <https://burtleburtle.net/bob/rand/isaacafa.html> (fetched 2026-12-05). |
| `isaac64_vectors.c` | The driver (written for this project). It includes `isaac64.c` with its `main` renamed out of the way. |

Values are 64-bit words in hexadecimal, as `%.8lx%.8lx` of the high and low halves.

## Reproducing

Any C compiler works; these were built with clang on Windows:

```
clang -O1 -w -std=gnu89 -Dmain=isaac64_reference_main isaac64_vectors.c -o isaac64_vectors
./isaac64_vectors zero > isaac64_zero.txt
./isaac64_vectors text > isaac64_text.txt
```

## Why they can be trusted

- The same clang toolchain, building Jenkins' `rand.c`, `readable.c` and
  `randtest.c` the same way, reproduces both of his published 32-bit files
  (`randvect.txt`, `randseed.txt`) byte for byte. That rules out toolchain issues
  such as `long` width or K&R-era C that newer compilers reject.
- `isaac64_vectors zero` matches the output of `isaac64.c`'s own `main`.
- The Pascal implementation was written from Jenkins' source independently of
  these files and matches all 512 + 2560 values, through both `GetUInt64` and
  `GetBytes` in odd chunk sizes.

The full procedure for all four ISAAC files is in
[`tests/vectors/isaac/README.md`](../../../tests/vectors/isaac/README.md).

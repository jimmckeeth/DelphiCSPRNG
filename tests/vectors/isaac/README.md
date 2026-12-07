# ISAAC / ISAAC-64 test vectors

Bob Jenkins' ISAAC is public domain; the reference sources in `reference/` are unmodified
copies from https://burtleburtle.net/bob/ (fetched 2026-12-05), except
`isaac64_vectors.c`, a small driver written for this project.

| File | Source | Contents |
| --- | --- | --- |
| `randvect.txt` | https://burtleburtle.net/bob/rand/randvect.txt | 32-bit ISAAC, all-zero seed, `randinit(TRUE)`, then two more `isaac()` blocks printed in index order (512 values) |
| `randseed.txt` | https://burtleburtle.net/bob/rand/randseed.txt | 32-bit ISAAC, `randtest.c` seed string, 2560 values read with the `rand()` macro (block from `randinit` first, `randrsl[255]` down to `[0]`) |
| `isaac64_zero.txt` | `reference/isaac64_vectors.c zero` | ISAAC-64, same procedure as `randvect.txt` (identical to `isaac64.c`'s own `main`) |
| `isaac64_text.txt` | `reference/isaac64_vectors.c text` | ISAAC-64, same procedure as `randseed.txt` |

How the files were produced and checked (clang 19+, any OS):

```
cd reference
clang -O1 -w -DNEVER rand.c -o randvect                 # == randvect.txt
clang -O1 -w -std=gnu89 -include stdint.h readable.c -o readable   # == randvect.txt
clang -O1 -w -std=gnu89 -include string.h randtest.c rand.c -o randtest  # == randseed.txt
clang -O1 -w isaac64.c -o isaac64                       # == isaac64_zero.txt (values)
clang -O1 -w -std=gnu89 -Dmain=isaac64_reference_main isaac64_vectors.c -o isaac64_vectors
./isaac64_vectors zero > ../isaac64_zero.txt
./isaac64_vectors text > ../isaac64_text.txt
```

Before trusting the ISAAC-64 driver, the same clang build was confirmed to reproduce both
published 32-bit files exactly. After changing any `.txt` file, run
`python tools/gen_vectors.py` to regenerate `tests/vectors/ISAACVectors.inc`.

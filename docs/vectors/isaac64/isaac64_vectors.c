/*
isaac64_vectors.c - DelphiCSPRNG test-vector driver for Bob Jenkins' isaac64.c.

Build (isaac64.c's own main is renamed out of the way):
  clang -O1 -Dmain=isaac64_reference_main isaac64_vectors.c -o isaac64_vectors
Usage:
  isaac64_vectors zero   same as isaac64.c's main: zero seed, randinit(TRUE), then
                         two more isaac64() blocks printed in index order
  isaac64_vectors text   like randtest.c for 32-bit ISAAC: the randtest.c seed string
                         copied into randrsl[] (little-endian bytes), randinit(TRUE),
                         then 10*256 values read with the rand() macro (consumer order)
*/
#include <string.h>
#include "isaac64.c"
#undef main

static char mytext[] = "This is <i>not</i> the right mytext.";

static void put(ub8 v, ub8 k)
{
  printf("%.8lx%.8lx", (unsigned long)(ub4)(v >> 32), (unsigned long)(ub4)v);
  printf(((k & 3) == 3) ? "\n" : " ");
}

int main(int argc, char **argv)
{
  ub8 i, j, k = 0;
  if (argc < 2) return 2;
  aa = bb = cc = 0;
  for (i = 0; i < RANDSIZ; ++i) { mm[i] = 0; randrsl[i] = 0; }
  if (strcmp(argv[1], "zero") == 0)
  {
    randinit(TRUE);
    for (i = 0; i < 2; ++i)
    {
      isaac64();
      for (j = 0; j < RANDSIZ; ++j) put(randrsl[j], k++);
    }
    return 0;
  }
  if (strcmp(argv[1], "text") == 0)
  {
    memcpy((char *)randrsl, mytext, sizeof(mytext));
    randinit(TRUE);
    for (i = 0; i < 10 * RANDSIZ; ++i) put(rand(), k++);
    return 0;
  }
  return 2;
}

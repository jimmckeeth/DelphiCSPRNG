#!/usr/bin/env python3
"""Generate the SHA-NI SHA-256 compression kernel, for Delphi and for C.

One description of the instruction sequence produces both outputs, so they cannot
drift apart:

  src/Holon.CSPRNG.Algorithms.SHA256NI.inc  Delphi BASM, Win32 and Win64 bodies
  src/native/holon_sha256ni.c               C with intrinsics, built into the Linux64
                                            static library by tools/build_native.py

The schedule is the standard one for the x86 SHA extensions (as in Intel's
reference code): the state is kept as ABEF / CDGH, each sha256rnds2 does two
rounds with the message words in xmm0, and sha256msg1 / sha256msg2 extend the
message schedule four words at a time.

Register use (both outputs; C uses variables named after the registers):
  xmm0 MSG (the implicit sha256rnds2 operand), xmm1 STATE0 (ABEF),
  xmm2 STATE1 (CDGH), xmm3..xmm6 MSG0..MSG3, xmm7 TMP.

The Delphi core takes one pointer argument, to this record (see
Holon.CSPRNG.Algorithms.HMACDRBG):

    offset 0     Save[16]  Cardinal  ABEF/CDGH at block start; caller's xmm6/xmm7 (x64)
    offset 64    State     pointer   8 Cardinals, H0..H7
    +P           Data      pointer   Blocks * 64 bytes
    +2P          Blocks    NativeUInt, at least 1
    +3P          Table     pointer   SHA256_K (64 Cardinals) followed by the byte-swap mask

Only volatile registers are used (x86: eax, ecx, edx; x64: rax, rcx, rdx), the
parameter is read by name, and xmm6/xmm7 are saved and restored on x64 (callee-saved
in the Win64 ABI). The SHA instructions are emitted as bytes because Delphi's
assembler does not accept them (10.3 does not know them at all).

Usage: python tools/gen_sha256ni.py
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MSG, S0, S1, TMP = 0, 1, 2, 7


def M(i):
    return 3 + i % 4


def block_ops():
    """The operations for one 64-byte block, between the save and the feed-forward."""
    ops = []
    for g in range(16):
        cur, prv, nxt = M(g), M(g - 1), M(g + 1)
        if g < 4:
            ops.append(('load_data', cur, 16 * g))
            ops.append(('bswap', cur))
        ops.append(('load_k', MSG, g))
        ops.append(('paddd', MSG, cur))
        ops.append(('rnds2', S1, S0))
        if 3 <= g <= 14:
            ops.append(('movdqa', TMP, cur))
            ops.append(('palignr', TMP, prv, 4))
            ops.append(('paddd', nxt, TMP))
            ops.append(('msg2', nxt, cur))
        ops.append(('pshufd', MSG, MSG, 0x0E))
        ops.append(('rnds2', S0, S1))
        if 1 <= g <= 12:
            ops.append(('msg1', prv, cur))
    return ops


SHA_OPCODE = {'rnds2': 0xCB, 'msg1': 0xCC, 'msg2': 0xCD}


class Basm:
    def __init__(self, x64):
        self.x64 = x64
        self.P = 8 if x64 else 4
        r = 'r' if x64 else 'e'
        self.args, self.data, self.tab = r + 'ax', r + 'dx', r + 'cx'
        self.out = []

    def emit(self, s):
        self.out.append('        ' + s)

    def op(self, o):
        k = o[0]
        if k == 'load_data':
            self.emit('movdqu  xmm%d, [%s+%d]' % (o[1], self.data, o[2]))
        elif k == 'bswap':
            self.emit('movdqu  xmm%d, [%s+256]' % (TMP, self.tab))
            self.emit('pshufb  xmm%d, xmm%d' % (o[1], TMP))
        elif k == 'load_k':
            self.emit('movdqu  xmm%d, [%s+%d]' % (o[1], self.tab, 16 * o[2]))
        elif k in ('paddd', 'movdqa'):
            self.emit('%-7s xmm%d, xmm%d' % (k, o[1], o[2]))
        elif k in ('palignr', 'pshufd', 'pblendw'):
            self.emit('%-7s xmm%d, xmm%d, %d' % (k, o[1], o[2], o[3]))
        elif k in SHA_OPCODE:
            modrm = 0xC0 | (o[1] << 3) | o[2]
            self.emit('db      $0F, $38, $%02X, $%02X   // sha256%s xmm%d, xmm%d' % (
                SHA_OPCODE[k], modrm, k, o[1], o[2]))
        else:
            raise ValueError(k)

    def generate(self):
        a, d, t, P = self.args, self.data, self.tab, self.P
        self.emit('mov     %s, Args' % a)
        if self.x64:
            self.emit('movdqu  [%s+32], xmm6' % a)
            self.emit('movdqu  [%s+48], xmm7' % a)
        # load the state and rearrange it to ABEF / CDGH
        self.emit('mov     %s, [%s+64]' % (d, a))
        self.emit('movdqu  xmm7, [%s]' % d)
        self.emit('movdqu  xmm2, [%s+16]' % d)
        self.emit('pshufd  xmm7, xmm7, $B1')
        self.emit('pshufd  xmm2, xmm2, $1B')
        self.emit('movdqa  xmm1, xmm7')
        self.emit('palignr xmm1, xmm2, 8')
        self.emit('pblendw xmm2, xmm7, $F0')
        self.emit('mov     %s, [%s+%d]' % (d, a, 64 + P))
        self.emit('mov     %s, [%s+%d]' % (t, a, 64 + 3 * P))
        self.out.append('@@Block:')
        self.emit('movdqu  [%s], xmm1' % a)
        self.emit('movdqu  [%s+16], xmm2' % a)
        for o in block_ops():
            self.op(o)
        self.emit('movdqu  xmm7, [%s]' % a)
        self.emit('paddd   xmm1, xmm7')
        self.emit('movdqu  xmm7, [%s+16]' % a)
        self.emit('paddd   xmm2, xmm7')
        self.emit('add     %s, 64' % d)
        self.emit('%s     %s ptr [%s+%d]' % ('dec', 'qword' if self.x64 else 'dword', a, 64 + 2 * P))
        self.emit('jnz     @@Block')
        # back to H0..H7 order and store
        self.emit('pshufd  xmm7, xmm1, $1B')
        self.emit('pshufd  xmm2, xmm2, $B1')
        self.emit('movdqa  xmm1, xmm7')
        self.emit('pblendw xmm1, xmm2, $F0')
        self.emit('palignr xmm2, xmm7, 8')
        self.emit('mov     %s, [%s+64]' % (d, a))
        self.emit('movdqu  [%s], xmm1' % d)
        self.emit('movdqu  [%s+16], xmm2' % d)
        # leave no message or state material in registers the caller does not restore
        for i in range(6 if self.x64 else 8):
            self.emit('pxor    xmm%d, xmm%d' % (i, i))
        if self.x64:
            self.emit('movdqu  xmm6, [%s+32]' % a)
            self.emit('movdqu  xmm7, [%s+48]' % a)
        return self.out


def c_op(o):
    x = lambda i: 'x%d' % i
    k = o[0]
    if k == 'load_data':
        return '%s = _mm_loadu_si128((const __m128i *)(data + %d));' % (x(o[1]), o[2])
    if k == 'bswap':
        return '%s = _mm_shuffle_epi8(%s, mask);' % (x(o[1]), x(o[1]))
    if k == 'load_k':
        return '%s = _mm_loadu_si128((const __m128i *)&K[%d]);' % (x(o[1]), 4 * o[2])
    if k == 'paddd':
        return '%s = _mm_add_epi32(%s, %s);' % (x(o[1]), x(o[1]), x(o[2]))
    if k == 'movdqa':
        return '%s = %s;' % (x(o[1]), x(o[2]))
    if k == 'palignr':
        return '%s = _mm_alignr_epi8(%s, %s, %d);' % (x(o[1]), x(o[1]), x(o[2]), o[3])
    if k == 'pshufd':
        return '%s = _mm_shuffle_epi32(%s, 0x%02X);' % (x(o[1]), x(o[2]), o[3])
    if k == 'rnds2':
        return '%s = _mm_sha256rnds2_epu32(%s, %s, x0);' % (x(o[1]), x(o[1]), x(o[2]))
    if k == 'msg1':
        return '%s = _mm_sha256msg1_epu32(%s, %s);' % (x(o[1]), x(o[1]), x(o[2]))
    if k == 'msg2':
        return '%s = _mm_sha256msg2_epu32(%s, %s);' % (x(o[1]), x(o[1]), x(o[2]))
    raise ValueError(k)


def sha256_k():
    from math import isqrt  # noqa: F401 (keeps the dependency list obvious)
    primes, n = [], 2
    while len(primes) < 64:
        if all(n % p for p in primes):
            primes.append(n)
        n += 1

    def icbrt(v):
        r = int(round(v ** (1 / 3)))
        while r ** 3 > v:
            r -= 1
        while (r + 1) ** 3 <= v:
            r += 1
        return r
    return [icbrt(p << 96) & 0xFFFFFFFF for p in primes]


BASM_HEADER = """{ DelphiCSPRNG - SHA-NI SHA-256 compression, any number of 64-byte blocks.
  GENERATED by tools/gen_sha256ni.py - do not edit by hand.

  Included by Holon.CSPRNG.Algorithms.HMACDRBG on Win32 and Win64, which declares
  TSHA256NIArgs / PSHA256NIArgs with the layout documented in the generator. The
  same schedule, as C intrinsics, is src/native/holon_sha256ni.c. }
"""

C_HEADER = """/* DelphiCSPRNG - SHA-NI SHA-256 compression, any number of 64-byte blocks.
   GENERATED by tools/gen_sha256ni.py - do not edit by hand.

   Built into src/native/linux64/libholonsha256ni.a by tools/build_native.py and
   linked by Holon.CSPRNG.Algorithms.HMACDRBG on Linux64 (Delphi's Linux compiler
   has no inline assembler). The same schedule, as Delphi BASM, is
   src/Holon.CSPRNG.Algorithms.SHA256NI.inc.

   SPDX-License-Identifier: AGPL-3.0-or-later */
#include <stddef.h>
#include <stdint.h>
#include <immintrin.h>
#include <cpuid.h>
"""


def gen_c():
    k = sha256_k()
    lines = [C_HEADER]
    lines.append('static const uint32_t K[64] = {')
    for i in range(0, 64, 4):
        lines.append('    ' + ', '.join('0x%08Xu' % v for v in k[i:i + 4]) + (',' if i < 60 else ''))
    lines.append('};')
    lines.append('')
    lines.append('/* 1 if the CPU has the SHA extensions plus the SSSE3 and SSE4.1 the kernel uses. */')
    lines.append('int holon_sha256ni_supported(void)')
    lines.append('{')
    lines.append('    unsigned a, b, c, d;')
    lines.append('    if (!__get_cpuid(1, &a, &b, &c, &d) || !(c & bit_SSSE3) || !(c & bit_SSE4_1))')
    lines.append('        return 0;')
    lines.append('    if (__get_cpuid_max(0, 0) < 7)')
    lines.append('        return 0;')
    lines.append('    __cpuid_count(7, 0, a, b, c, d);')
    lines.append('    return (b >> 29) & 1;')
    lines.append('}')
    lines.append('')
    lines.append('/* state: H0..H7; data: blocks * 64 bytes; blocks >= 1. */')
    lines.append('__attribute__((target("sha,ssse3,sse4.1")))')
    lines.append('void holon_sha256ni_blocks(uint32_t *state, const uint8_t *data, size_t blocks)')
    lines.append('{')
    lines.append('    const __m128i mask = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);')
    lines.append('    __m128i x0, x1, x2, x3, x4, x5, x6, x7, save0, save1;')
    lines.append('    x3 = x4 = x5 = x6 = _mm_setzero_si128();')
    body = [
        'x7 = _mm_loadu_si128((const __m128i *)&state[0]);',
        'x2 = _mm_loadu_si128((const __m128i *)&state[4]);',
        'x7 = _mm_shuffle_epi32(x7, 0xB1);',
        'x2 = _mm_shuffle_epi32(x2, 0x1B);',
        'x1 = _mm_alignr_epi8(x7, x2, 8);',
        'x2 = _mm_blend_epi16(x2, x7, 0xF0);',
    ]
    lines += ['    ' + s for s in body]
    lines.append('    do {')
    lines.append('        save0 = x1;')
    lines.append('        save1 = x2;')
    lines += ['        ' + c_op(o) for o in block_ops()]
    lines.append('        x1 = _mm_add_epi32(x1, save0);')
    lines.append('        x2 = _mm_add_epi32(x2, save1);')
    lines.append('        data += 64;')
    lines.append('    } while (--blocks);')
    tail = [
        'x7 = _mm_shuffle_epi32(x1, 0x1B);',
        'x2 = _mm_shuffle_epi32(x2, 0xB1);',
        'x1 = _mm_blend_epi16(x7, x2, 0xF0);',
        'x2 = _mm_alignr_epi8(x2, x7, 8);',
        '_mm_storeu_si128((__m128i *)&state[0], x1);',
        '_mm_storeu_si128((__m128i *)&state[4], x2);',
    ]
    lines += ['    ' + s for s in tail]
    lines.append('}')
    return '\n'.join(lines) + '\n'


def gen_basm():
    lines = [BASM_HEADER]
    lines.append('procedure SHA256NICore(Args: PSHA256NIArgs);')
    lines.append('{$IFDEF CPUX64}')
    lines.append('asm')
    lines += Basm(True).generate()
    lines.append('end;')
    lines.append('{$ELSE}')
    lines.append('asm')
    lines += Basm(False).generate()
    lines.append('end;')
    lines.append('{$ENDIF}')
    return '\n'.join(lines) + '\n'


def write(rel, text):
    path = os.path.join(ROOT, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', newline='\r\n' if rel.endswith('.inc') else '\n') as f:
        f.write(text)
    print('wrote', rel)


if __name__ == '__main__':
    write('src/Holon.CSPRNG.Algorithms.SHA256NI.inc', gen_basm())
    write('src/native/holon_sha256ni.c', gen_c())

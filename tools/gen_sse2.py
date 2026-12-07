#!/usr/bin/env python3
"""Generate src/Holon.ChaCha.SSE2.inc: the SSE2 ChaCha core, four blocks at a time.

The core works "vertically": xmm register k holds state word k of four consecutive
blocks (one block per 32-bit lane), so one SSE2 instruction runs the same step of
the quarter round for all four blocks. x64 has 16 xmm registers, x86 only 8, so
the generator keeps the state words in registers where it can and spills the rest
to a scratch area, choosing each victim by furthest next use (Belady). The same
description produces both the x86 and the x64 body, so the two cannot drift apart.

The core takes one pointer argument, to this record (see Holon.ChaCha.SSE2.pas):

    offset 0    Input[64]   Cardinal  16 state words x 4 lanes (word-major)
    offset 256  Scratch[64] Cardinal  spill area
    offset 512  Save[40]    Cardinal  caller's xmm6..xmm15 (x64 only)
    offset 672  Dst         pointer   output: 4 consecutive 64-byte blocks
    +P          Src         pointer   nil -> raw keystream, else Dst := Src xor keystream
    +2P         DoubleRounds NativeInt

It computes the four blocks (rounds, then feed-forward addition of Input),
transposes them back to byte order and writes them to Dst. Only volatile
registers are used (x86: eax, ecx, edx; x64: rax, rcx, rdx), the parameter is
read by name so the calling convention does not matter, and xmm6..15 are saved
and restored on x64 (callee-saved in the Win64 ABI). Labels use the @@ form,
which both Delphi's BASM and FPC's Intel-syntax assembler accept.

Usage: python tools/gen_sse2.py [output.inc]
"""
import sys

COLUMN = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
DIAGONAL = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def quarter_round_steps(a, b, c, d):
    return [
        ('add', a, b), ('xor', d, a), ('rot', d, 16),
        ('add', c, d), ('xor', b, c), ('rot', b, 12),
        ('add', a, b), ('xor', d, a), ('rot', d, 8),
        ('add', c, d), ('xor', b, c), ('rot', b, 7),
    ]


def double_round_ops(interleave):
    ops = []
    for half in (COLUMN, DIAGONAL):
        steps = [quarter_round_steps(*q) for q in half]
        if interleave:
            # one step of all four quarter rounds at a time: four independent
            # dependency chains in flight
            for i in range(12):
                for s in steps:
                    ops.append(s[i])
        else:
            for s in steps:
                ops.extend(s)
    return ops


def words_of(op):
    return [op[1]] if op[0] == 'rot' else [op[1], op[2]]


class Gen:
    def __init__(self, x64):
        self.x64 = x64
        self.P = 8 if x64 else 4
        self.args = 'rax' if x64 else 'eax'
        nregs = 16 if x64 else 8
        self.temp = 'xmm%d' % (nregs - 1)
        self.regs = ['xmm%d' % i for i in range(nregs - 1)]
        # home: words 0..n-1 live in registers, the rest in scratch
        self.home = {}
        for w in range(16):
            self.home[w] = self.regs[w] if w < len(self.regs) else None
        self.out = []

    def emit(self, s):
        self.out.append('        ' + s)

    def inp(self, w):
        return '[%s+%d]' % (self.args, 16 * w)

    def scr(self, w):
        return '[%s+%d]' % (self.args, 256 + 16 * w)

    def save(self, i):
        return '[%s+%d]' % (self.args, 512 + 16 * i)

    def body(self, ops):
        # simulate a double round from the home layout, then restore it
        reg_word = {r: None for r in self.regs}
        loc = {}
        for w in range(16):
            loc[w] = self.home[w]
            if self.home[w]:
                reg_word[self.home[w]] = w
        # Scratch copies of register-homed words are stale at the top of every
        # iteration (the previous one changed them), so count them as dirty.
        dirty = set(w for w in range(16) if self.home[w])

        def next_use(w, i):
            for j in range(i, len(ops)):
                if w in words_of(ops[j]):
                    return j
            return 10 ** 9

        def ensure(w, i, pinned):
            if loc[w]:
                return loc[w]
            free = [r for r in self.regs if reg_word[r] is None]
            if free:
                r = free[0]
            else:
                cands = [r for r in self.regs if reg_word[r] not in pinned]
                r = max(cands, key=lambda r: next_use(reg_word[r], i))
                v = reg_word[r]
                if v in dirty:
                    self.emit('movdqu  %s, %s' % (self.scr(v), r))
                    dirty.discard(v)
                loc[v] = None
            self.emit('movdqu  %s, %s' % (r, self.scr(w)))
            reg_word[r] = w
            loc[w] = r
            return r

        for i, op in enumerate(ops):
            ws = words_of(op)
            regs = [ensure(w, i, ws) for w in ws]
            if op[0] == 'add':
                self.emit('paddd   %s, %s' % (regs[0], regs[1]))
            elif op[0] == 'xor':
                self.emit('pxor    %s, %s' % (regs[0], regs[1]))
            else:
                r, n = regs[0], op[2]
                if n == 16:
                    # swap the 16-bit halves of every dword
                    self.emit('pshuflw %s, %s, 177' % (r, r))
                    self.emit('pshufhw %s, %s, 177' % (r, r))
                else:
                    self.emit('movdqa  %s, %s' % (self.temp, r))
                    self.emit('pslld   %s, %d' % (r, n))
                    self.emit('psrld   %s, %d' % (self.temp, 32 - n))
                    self.emit('por     %s, %s' % (r, self.temp))
            dirty.add(op[1])

        # back to the home layout: spill every displaced word, then reload homes
        for r in self.regs:
            w = reg_word[r]
            if w is not None and self.home[w] != r:
                if w in dirty:
                    self.emit('movdqu  %s, %s' % (self.scr(w), r))
                    dirty.discard(w)
                loc[w] = None
                reg_word[r] = None
        for r in self.regs:
            hw = [w for w in range(16) if self.home[w] == r][0]
            if reg_word[r] is None:
                self.emit('movdqu  %s, %s' % (r, self.scr(hw)))
                reg_word[r] = hw
                loc[hw] = r
        # scratch-homed words modified in registers have already been spilled above

    def output(self, xor):
        a = self.args
        dst = 'rdx' if self.x64 else 'edx'
        src = 'rcx' if self.x64 else 'ecx'
        for k in range(4):
            for i in range(4):
                self.emit('movdqu  xmm%d, %s' % (i, self.scr(4 * k + i)))
            for i in range(4):
                self.emit('movdqu  xmm4, %s' % self.inp(4 * k + i))
                self.emit('paddd   xmm%d, xmm4' % i)
            # 4x4 dword transpose: lanes (blocks) become rows
            for line in ('movdqa  xmm4, xmm0', 'punpckldq xmm4, xmm1', 'punpckhdq xmm0, xmm1',
                         'movdqa  xmm5, xmm2', 'punpckldq xmm5, xmm3', 'punpckhdq xmm2, xmm3',
                         'movdqa  xmm1, xmm4', 'punpcklqdq xmm4, xmm5', 'punpckhqdq xmm1, xmm5',
                         'movdqa  xmm3, xmm0', 'punpcklqdq xmm0, xmm2', 'punpckhqdq xmm3, xmm2'):
                self.emit(line)
            for j, r in enumerate(('xmm4', 'xmm1', 'xmm0', 'xmm3')):
                off = 64 * j + 16 * k
                if xor:
                    self.emit('movdqu  xmm6, [%s+%d]' % (src, off))
                    self.emit('pxor    %s, xmm6' % r)
                self.emit('movdqu  [%s+%d], %s' % (dst, off, r))

    def generate(self):
        a = self.args
        self.emit('mov     %s, Args' % a)
        if self.x64:
            for i in range(10):
                self.emit('movdqu  %s, xmm%d' % (self.save(i), 6 + i))
        for w in range(16):
            if self.home[w]:
                self.emit('movdqu  %s, %s' % (self.home[w], self.inp(w)))
            else:
                self.emit('movdqu  %s, %s' % (self.temp, self.inp(w)))
                self.emit('movdqu  %s, %s' % (self.scr(w), self.temp))
        cnt = 'rcx' if self.x64 else 'ecx'
        self.emit('mov     %s, [%s+%d]' % (cnt, a, 672 + 2 * self.P))
        self.out.append('@@DoubleRound:')
        self.body(double_round_ops(interleave=self.x64))
        self.emit('dec     %s' % cnt)
        self.emit('jnz     @@DoubleRound')
        for w in range(16):
            if self.home[w]:
                self.emit('movdqu  %s, %s' % (self.scr(w), self.home[w]))
        dst = 'rdx' if self.x64 else 'edx'
        src = 'rcx' if self.x64 else 'ecx'
        self.emit('mov     %s, [%s+%d]' % (dst, a, 672))
        self.emit('mov     %s, [%s+%d]' % (src, a, 672 + self.P))
        self.emit('test    %s, %s' % (src, src))
        self.emit('jz      @@NoXor')
        self.output(xor=True)
        self.emit('jmp     @@Done')
        self.out.append('@@NoXor:')
        self.output(xor=False)
        self.out.append('@@Done:')
        # leave no keystream behind in registers the caller does not restore
        for i in range(6 if self.x64 else 8):
            self.emit('pxor    xmm%d, xmm%d' % (i, i))
        if self.x64:
            for i in range(10):
                self.emit('movdqu  xmm%d, %s' % (6 + i, self.save(i)))
        return self.out


HEADER = """{ ChaChaPascal - SSE2 ChaCha core, four blocks per call.
  GENERATED by tools/gen_sse2.py - do not edit by hand.

  Included by the SSE2 kernel unit, which defines HOLON_CHACHA_SSE2_X86 or
  HOLON_CHACHA_SSE2_X64 and declares TChaChaSSE2Args / PChaChaSSE2Args with the
  layout documented in tools/gen_sse2.py (checked there with SizeOf asserts). }
"""


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'src/Holon.ChaCha.SSE2.inc'
    lines = [HEADER]
    lines.append('procedure ChaChaSSE2Core4(Args: PChaChaSSE2Args);')
    lines.append('{$IFDEF HOLON_CHACHA_SSE2_X64}')
    lines.append('asm')
    lines += Gen(True).generate()
    lines.append('end;')
    lines.append('{$ELSE}')
    lines.append('asm')
    lines += Gen(False).generate()
    lines.append('end;')
    lines.append('{$ENDIF}')
    with open(path, 'w', newline='\r\n') as f:
        f.write('\n'.join(lines) + '\n')
    print('wrote', path)


if __name__ == '__main__':
    main()

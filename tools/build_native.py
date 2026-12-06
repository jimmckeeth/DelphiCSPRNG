#!/usr/bin/env python3
"""Build src/native/linux64/libholonsha256ni.a, the SHA-NI SHA-256 kernel that
Holon.CSPRNG.Algorithms.HMACDRBG links on Linux64.

Delphi's Linux compiler has no inline assembler, but it links static libraries
(its RTL links libpcre_PIC.a the same way), so the kernel is C with intrinsics,
compiled by clang. Cross-compiling works from Windows: clang needs no Linux
headers here because the source only uses clang's own freestanding headers.

    python tools/build_native.py            # build the library
    python tools/build_native.py --check    # build into a temp folder, compare checksums

The library is not kept in the source tree; it is attached to the GitHub release
(tools/fetch_native.py downloads it). Its SHA-256 is committed as
src/native/linux64/libholonsha256ni.a.sha256. llvm-ar writes deterministic
archives, so --check confirms the release file is exactly what this source
produces. That holds with the same clang version (LLVM 22.1.8 built the release
file); another version can change the bytes but not the behavior, which the DUnitX
kernel cross-check covers.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'src', 'native', 'holon_sha256ni.c')
LIB = os.path.join(ROOT, 'src', 'native', 'linux64', 'libholonsha256ni.a')
SUM = LIB + '.sha256'


def tool(name):
    found = shutil.which(name)
    if found:
        return found
    for d in (r'C:\Program Files\LLVM\bin', '/usr/bin', '/usr/local/bin'):
        p = os.path.join(d, name + ('.exe' if os.name == 'nt' else ''))
        if os.path.exists(p):
            return p
    sys.exit('cannot find %s (install LLVM/clang)' % name)


def build(out_lib):
    tmp = tempfile.mkdtemp()
    try:
        obj = os.path.join(tmp, 'holon_sha256ni.o')
        subprocess.check_call([
            tool('clang'), '--target=x86_64-linux-gnu', '-ffreestanding', '-fPIC', '-O2',
            '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-fno-ident',
            '-ffile-prefix-map=%s=.' % ROOT, '-c', SRC, '-o', obj])
        os.makedirs(os.path.dirname(out_lib), exist_ok=True)
        if os.path.exists(out_lib):
            os.remove(out_lib)
        subprocess.check_call([tool('llvm-ar'), 'rcsD', out_lib, obj])
    finally:
        shutil.rmtree(tmp)


def sha256(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    if '--check' in sys.argv:
        tmp = tempfile.mkdtemp()
        try:
            fresh = os.path.join(tmp, 'lib.a')
            build(fresh)
            got = sha256(fresh)
        finally:
            shutil.rmtree(tmp)
        want = open(SUM, encoding='ascii').read().split()[0].lower()
        print('SHA-256', got)
        print('identical to the release library' if got == want else
              'DIFFERENT from the release library (%s); expected with another clang version' % want)
        sys.exit(0 if got == want else 1)
    build(LIB)
    print('wrote', os.path.relpath(LIB, ROOT), os.path.getsize(LIB), 'bytes, SHA-256', sha256(LIB))


if __name__ == '__main__':
    main()

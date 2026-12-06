#!/usr/bin/env python3
"""Download the prebuilt Linux64 SHA-NI kernel, libholonsha256ni.a, from the
GitHub release and check it against the SHA-256 committed next to it.

    python tools/fetch_native.py

The library is not kept in the source tree. This puts it at
src/native/linux64/libholonsha256ni.a, where the repo's Linux64 projects look for
it. To build it yourself instead, see src/native/README.md.

The download is accepted only if its SHA-256 matches
src/native/linux64/libholonsha256ni.a.sha256, which is committed with the source
it was built from. tools/build_native.py --check rebuilds the library from that
source and compares it with the same checksum.
"""
import hashlib
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(ROOT, 'src', 'native', 'linux64', 'libholonsha256ni.a')
SUM = LIB + '.sha256'
RELEASE_TAG = 'libholonsha256ni-v1'
URL = ('https://github.com/jimmckeeth/DelphiCSPRNG/releases/download/%s/libholonsha256ni.a'
       % RELEASE_TAG)


def expected_sha256():
    with open(SUM, encoding='ascii') as f:
        return f.read().split()[0].lower()


def main():
    want = expected_sha256()
    print('downloading', URL)
    with urllib.request.urlopen(URL, timeout=60) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        sys.exit('SHA-256 mismatch: got %s, expected %s; not saved' % (got, want))
    os.makedirs(os.path.dirname(LIB), exist_ok=True)
    with open(LIB, 'wb') as f:
        f.write(data)
    print('wrote', os.path.relpath(LIB, ROOT), len(data), 'bytes, SHA-256 verified')


if __name__ == '__main__':
    main()

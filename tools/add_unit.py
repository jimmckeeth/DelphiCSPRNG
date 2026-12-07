"""Add a unit to a .dpr uses clause and the matching .dproj DCCReference list.
Usage: python tools/add_unit.py <dpr> <dproj> <UnitName> <relative path from project dir>
Keeps each file's BOM and writes CRLF line endings."""
import sys, re

def read(p):
    raw = open(p, 'rb').read()
    bom = raw.startswith(b'\xef\xbb\xbf')
    return raw.decode('utf-8-sig').replace('\r\n', '\n'), bom

def write(p, s, bom):
    with open(p, 'w', encoding='utf-8-sig' if bom else 'utf-8', newline='\r\n') as f:
        f.write(s)

dpr, dproj, unit, path = sys.argv[1:5]
s, sbom = read(dpr)
if f"{unit} in " not in s:
    # append after the last "Unit in 'path'" entry of the uses clause
    m = list(re.finditer(r"^([ \t]*)([\w.]+ in '[^']+')([,;])", s, re.M))
    last = m[-1]
    indent = last.group(1)
    s = s[:last.start()] + f"{indent}{last.group(2)},\n{indent}{unit} in '{path}'{last.group(3)}" + s[last.end():]
    write(dpr, s, sbom)
d, dbom = read(dproj)
if f'Include="{path}"' not in d:
    m = list(re.finditer(r'^([ \t]*)<DCCReference Include="[^"]+"\s*/>[ \t]*$', d, re.M))
    last = m[-1]
    d = d[:last.end()] + f'\n{last.group(1)}<DCCReference Include="{path}"/>' + d[last.end():]
    write(dproj, d, dbom)
print('ok', unit)

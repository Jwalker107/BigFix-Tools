#!/usr/bin/env python3
"""
Parse a BigFix client "site listing" response - the body a BES relay/root
returns to a client asking for the list of sites it may subscribe to.

Usage:  python parse_site_listing.py site_listing.bin [--dump OUTDIR]

Layout notes
------------
The body is a flat, little-endian record stream (no global header).
  * strings  : uint32 byte-count prefix, no NUL terminator, windows-1252
  * blobs    : uint32 byte-count prefix, raw bytes (S/MIME documents)
  * times    : uint64 microseconds since 1970-01-01 UTC
Every site carries its own S/MIME-signed masthead plus the signed
"Subscribe to Site" / "Unsubscribe from Site" action documents the console
would send, stored verbatim.
Section 1 = gathered/external sites and the action site.
Section 2 = operator-created custom sites, each introduced by the ASCII
            magic "CSEB"; the stream ends with a bare "CSEB" + 9 zero bytes.
"""
import struct, sys, re, os, datetime


class R:
    def __init__(self, d, p=0):
        self.d, self.p = d, p

    def u8(self):
        v = self.d[self.p]; self.p += 1; return v

    def u16(self):
        v = struct.unpack_from('<H', self.d, self.p)[0]; self.p += 2; return v

    def u32(self):
        v = struct.unpack_from('<I', self.d, self.p)[0]; self.p += 4; return v

    def u64(self):
        v = struct.unpack_from('<Q', self.d, self.p)[0]; self.p += 8; return v

    def raw(self, n):
        v = self.d[self.p:self.p + n]; self.p += n; return v

    def blob(self):
        return self.raw(self.u32())

    def s(self):
        return self.blob().decode('windows-1252', 'replace')


def ts(v):
    return (datetime.datetime.fromtimestamp(v / 1e6, datetime.UTC)
            .strftime('%Y-%m-%d %H:%M:%S') if v else None)


def dechunk(raw):
    """Strip the HTTP response head and chunked transfer encoding, if present."""
    if not raw.startswith(b'HTTP/'):
        return raw
    i = raw.find(b'\r\n\r\n') + 4
    if b'transfer-encoding: chunked' not in raw[:i].lower():
        return raw[i:]
    out = bytearray()
    while True:
        j = raw.find(b'\r\n', i)
        n = int(raw[i:j].split(b';')[0], 16)
        if n == 0:
            break
        out += raw[j + 2:j + 2 + n]
        i = j + 2 + n + 2
    return bytes(out)


def read_filter(r):
    """The console 'subscribe by computer group' SearchFilter definition."""
    flag = r.u8(); r.u16()                       # 0..3, meaning not yet pinned down
    comps = []
    for _ in range(r.u32()):
        c = dict(integer_id=r.u32(), site_id=r.u32(),
                 analysis_id=r.u32(), property_id=r.u32())
        r.raw(16)                                # reserved, always zero
        c['comparison_id'] = r.u16()
        c['search_text'] = r.s()
        c['relevance'] = r.s()
        r.s()                                    # reserved / unused
        c['property_name'] = r.s()
        r.s()                                    # reserved / unused
        comps.append(c)
    r.u8()                                       # 0x01 terminator
    return dict(flag=flag, components=comps, xml=r.s())


def read_actions(r, end):
    """Signed action documents, up to the next record or section end."""
    out = []
    while r.p + 4 <= end:
        n = struct.unpack_from('<I', r.d, r.p)[0]
        if not (0 < n <= end - r.p - 4) or r.d[r.p + 4:r.p + 17] != b'MIME-Version:':
            break
        r.p += 4
        out.append(r.raw(n))
    return out


def subject(blob):
    m = re.search(rb'Subject: (.*)', blob[:8000])
    return m.group(1).decode('latin1').strip() if m else ''


def find_starts(d, limit):
    """Signature: 01 <00|01> <id><id><id> 00000000 <lenstr name> <lenstr url>."""
    starts, q = [], 0
    while q < limit - 64:
        if d[q] == 1 and d[q + 1] in (0, 1):
            a, b, c = struct.unpack_from('<III', d, q + 2)
            if a == b == c and struct.unpack_from('<I', d, q + 14)[0] == 0:
                n = struct.unpack_from('<I', d, q + 18)[0]
                if 0 < n < 128 and all(32 <= ch < 127 for ch in d[q + 22:q + 22 + n]):
                    o = q + 22 + n
                    ul = struct.unpack_from('<I', d, o)[0]
                    u = d[o + 4:o + 4 + ul]
                    if 0 < ul < 1024 and b'://' in u and all(32 <= ch < 127 for ch in u):
                        starts.append(q)
                        q = o + 4 + ul
                        continue
        q += 1
    return starts


def common_tail(r, s):
    s['name'] = r.s()
    s['gather_url'] = r.s()
    s['display_name'] = r.s()
    s['version'] = r.u32(); r.u32()              # version appears twice
    s['f1'], s['f2'] = r.u8(), r.u8()
    s['owner'] = r.s()                           # empty unless custom site
    s['modified'] = ts(r.u64())
    s['gathered'] = ts(r.u64())
    r.u32()                                      # reserved
    s['masthead'] = r.blob()                     # empty for custom sites
    s['filter'] = read_filter(r)


def parse(d):
    sites = []
    csec = d.find(b'CSEB')
    limit = csec if csec >= 0 else len(d)

    starts = find_starts(d, limit)
    for k, st in enumerate(starts):
        end = starts[k + 1] if k + 1 < len(starts) else limit
        r = R(d, st)
        s = {'flags': r.u8()}
        s['is_actionsite'] = r.u8()
        s['site_id'] = r.u32(); r.u32(); r.u32(); r.u32()
        common_tail(r, s)
        s['actions'] = read_actions(r, end)
        s['kind'] = 'actionsite' if s['is_actionsite'] else 'external'
        sites.append(s)

    for m in re.finditer(rb'CSEB', d):
        st = m.start()
        if st + 48 > len(d):
            continue
        r = R(d, st + 4)
        r.u64()
        flags, typ = r.u8(), r.u8()
        if typ != 3:
            continue
        r.raw(8)
        s = {'kind': 'custom', 'flags': flags, 'site_type': typ,
             'is_actionsite': 0}
        s['site_id'] = r.u32()
        s['subtype'] = r.u32()
        common_tail(r, s)
        nxt = d.find(b'CSEB', st + 4)
        s['actions'] = read_actions(r, nxt if nxt > 0 else len(d))
        sites.append(s)
    return sites


def main():
    path = sys.argv[1]
    outdir = None
    if '--dump' in sys.argv:
        outdir = sys.argv[sys.argv.index('--dump') + 1]
        os.makedirs(outdir, exist_ok=True)
    sites = parse(dechunk(open(path, 'rb').read()))
    print('%d sites\n' % len(sites))
    for s in sites:
        print('[%-10s] id=%-12s v%-7s %s  %s'
              % (s['kind'], s['site_id'], s['version'], s['modified'], s['name']))
        if s['display_name'] != s['name']:
            print('%13sdisplay : %s' % ('', s['display_name']))
        print('%13surl     : %s' % ('', s['gather_url']))
        if s['owner']:
            print('%13sowner   : %s' % ('', s['owner']))
        if s['masthead']:
            print('%13smasthead: %d bytes' % ('', len(s['masthead'])))
        for c in s['filter']['components']:
            print('%13sfilter  : %s (cmp=%d) %r'
                  % ('', c['property_name'], c['comparison_id'], c['search_text']))
        for b in s['actions']:
            print('%13saction  : %7d B  %s' % ('', len(b), subject(b)[:88]))
        if outdir:
            safe = re.sub(r'[^A-Za-z0-9_.-]', '_', s['name'])
            if s['masthead']:
                open(os.path.join(outdir, safe + '.efxm'), 'wb').write(s['masthead'])
            for i, b in enumerate(s['actions']):
                open(os.path.join(outdir, '%s.action%d.smime' % (safe, i)), 'wb').write(b)
        print()


if __name__ == '__main__':
    main()

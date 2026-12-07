#!/usr/bin/env python3
"""
Download a BigFix external content site and unpack it back into the on-disk
source layout that BFPropTool / the Repository Site gather consume.

    python site_download.py export http://sync.bigfix.com/cgi-bin/bfgather/bessupport -o out/
    python site_download.py export <gather_url> --version 1521 -o out/
    python site_download.py diff   <gather_url>
    python site_download.py diff   <gather_url_a> <gather_url_b> --version 7 --version2 6
    python site_download.py diffsite <gather_url> --from 424
    python site_download.py --diffsite <gather_url> --from 424

The gather protocol
-------------------
Worked out by observation against sync.bigfix.com; none of it is from HCL
documentation, so treat the names below as descriptive. See site_download.md.

  GET <gather_url>
      S/MIME-signed `multipart/x-directory2`. The outer part's headers carry
      `Version`, `FullSiteURL` and `SiteDiffBaseURL`; each inner part names one
      file with URL / NAME / MODIFIED / SIZE / TYPE / HASH / HASHINFO.
      NAME is URL-encoded. TYPE is FILE (gathered by clients: the .fxf content
      bundles plus OtherFiles) or NONCLIENTFILE (server-side only).

  <base>/<site>_<version>/__dirlist
      The same directory listing, unsigned, for *that* version. This is what
      makes an arbitrary-version download possible: the CGI above only ever
      describes the current version. (__sdirlist is the signed form,
      __sdirlistc the compressed signed form.)

  <base>/<site>_<version>/__fullsite
      Every TYPE=FILE entry in one container: the 8 bytes `##SC001\\0`, a
      uint32, then a zlib stream. Inflated, it is a flat record stream of
      `0x5f <u8 namelen> <name NUL> <u8 datelen> <rfc822 date> <uint32 size>
      <bytes>`, ending with `0x5f 0x00`.

  <base>/<site>_<version>/__diffsite<N>
      The incremental form of __fullsite: the same container and the same
      record stream, but holding only what changed since version N. A record
      named `__dif_<file>` is a byte delta against that version's copy of the
      file; a record named `<file>` plainly is a whole new body. Only TYPE=FILE
      entries appear -- NonClientFiles are never in it. A delta body is a flat
      opcode stream, `<op><operand>` repeated, where the opcode byte's high
      nibble is the operation and its low nibble is the width in bytes of the
      little-endian operand that follows:

          0x4w  COPY n     copy the next n bytes of the old file
          0x2w  DELETE n   skip the next n bytes of the old file
          0x1w  INSERT n   emit the n literal bytes that follow the operand

      Nothing else appears, and the ops are strictly sequential: there is no
      seek, so an old file is read once from start to end. Deltas were verified
      to rebuild their target byte-for-byte.

An .fxf is a MIME `multipart/digest` whose headers describe one source
directory (Subject = directory name, X-Relevant-When = its digest relevance)
and whose parts are either nested digests (sub-directories) or
`multipart/related` content items (one .bes file each).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import email
import email.message
import hashlib
import os
import posixpath
import re
import struct
import sys
import urllib.parse
import zlib
from typing import Iterable, Iterator, Sequence
from xml.sax.saxutils import escape, quoteattr

import requests

__version__ = "1.0.0"

DEFAULT_TIMEOUT = 60.0
DEFAULT_RETRIES = 3
DEFAULT_WORKERS = 12
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})

SC_MAGIC = b"##SC001\x00"
RECORD_MARK = 0x5F

#: Periods digest.xsd accepts, smallest first, as (seconds, ISO-8601 literal).
LEGAL_PERIODS: tuple[tuple[int, str], ...] = (
    (0, "PT0S"), (60, "PT1M"), (300, "PT5M"), (900, "PT15M"), (1800, "PT30M"),
    (3600, "PT1H"), (7200, "PT2H"), (14400, "PT4H"), (21600, "PT6H"),
    (28800, "PT8H"), (43200, "PT12H"), (86400, "P1D"), (172800, "P2D"),
    (259200, "P3D"), (432000, "P5D"), (604800, "P7D"), (1296000, "P15D"),
    (2419200, "P28D"), (2592000, "P30D"),
)

#: X-Fixlet-* headers that map onto a named BES element rather than a MIMEField.
MAPPED_HEADERS = {
    "subject", "content-type", "mime-version",
    "x-relevant-when", "x-fixlet-id", "x-fixlet-type", "x-fixlet-category",
    "x-fixlet-source", "x-fixlet-source-id", "x-fixlet-source-release-date",
    "x-fixlet-source-severity", "x-fixlet-cve", "x-fixlet-sans",
    "x-fixlet-download-size", "x-fixlet-default-action",
    "successcriteria", "actionsettings",
}

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

# Characters Windows forbids in a filename, plus the ones git dislikes.
_BAD_FILENAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

_LINK_GROUP = re.compile(
    r"<!--\s*StartBESFixletPrelink\s*-->(?P<pre>.*?)<!--\s*EndBESFixletPrelink\s*-->"
    r"(?P<anchor>.*?)<!--\s*StartBESFixletLink\s*-->(?P<link>.*?)<!--\s*EndBESFixletLink\s*-->"
    r"(?P<close>.*?)<!--\s*StartBESFixletPostlink\s*-->(?P<post>.*?)<!--\s*EndBESFixletPostlink\s*-->",
    re.S,
)


class SiteError(RuntimeError):
    """Anything that should stop the run with a readable message."""


# --------------------------------------------------------------------------
# transport
# --------------------------------------------------------------------------

class Fetcher:
    """HTTP GETs with retry/backoff, a shared connection pool, and a cache."""

    def __init__(self, verify=True, timeout=DEFAULT_TIMEOUT,
                 retries=DEFAULT_RETRIES, workers=DEFAULT_WORKERS, quiet=False):
        self.verify = verify
        self.timeout = timeout
        self.retries = max(1, retries)
        self.workers = max(1, workers)
        self.quiet = quiet
        self.session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=self.workers, pool_maxsize=self.workers)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.bytes_downloaded = 0

    def note(self, msg: str) -> None:
        if not self.quiet:
            print(msg, file=sys.stderr)

    def get(self, url: str, allow_404: bool = False) -> bytes | None:
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                resp = self.session.get(
                    url, verify=self.verify, timeout=self.timeout)
            except requests.RequestException as exc:
                last = exc
            else:
                if resp.status_code == 404 and allow_404:
                    return None
                if resp.status_code < 400:
                    self.bytes_downloaded += len(resp.content)
                    return resp.content
                if resp.status_code not in RETRY_STATUS:
                    raise SiteError("GET %s -> HTTP %d" % (url, resp.status_code))
                last = SiteError("GET %s -> HTTP %d" % (url, resp.status_code))
            if attempt + 1 < self.retries:
                # 1s, 2s, 4s...
                import time
                time.sleep(2 ** attempt)
        raise SiteError("GET %s failed after %d attempts: %s"
                        % (url, self.retries, last))

    def get_many(self, urls: Sequence[str]) -> dict[str, bytes]:
        """Fetch in parallel. Raises on the first failure."""
        out: dict[str, bytes] = {}
        if not urls:
            return out
        with concurrent.futures.ThreadPoolExecutor(self.workers) as pool:
            futures = {pool.submit(self.get, u): u for u in urls}
            done = 0
            for fut in concurrent.futures.as_completed(futures):
                out[futures[fut]] = fut.result()
                done += 1
                if not self.quiet and done % 50 == 0:
                    print("  ... %d/%d" % (done, len(urls)), file=sys.stderr)
        return out


# --------------------------------------------------------------------------
# the directory listing (__dirlist / the gather CGI response)
# --------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Entry:
    """One file in a site's directory listing."""
    name: str                 # decoded, e.g. "BES Support.fxf"
    url: str
    kind: str                 # "FILE" or "NONCLIENTFILE"
    size: int
    modified: str
    sha1: str
    sha256: str

    @property
    def is_fxf(self) -> bool:
        return self.kind == "FILE" and self.name.lower().endswith(".fxf")


@dataclasses.dataclass(frozen=True)
class Listing:
    version: int
    base: str                 # ".../bfsites/bessupport_1522/"
    entries: tuple[Entry, ...]

    def by_kind(self, kind: str) -> list[Entry]:
        return [e for e in self.entries if e.kind == kind]


def _strip_smime(raw: bytes) -> bytes:
    """Return the signed payload of an S/MIME message, or raw if unsigned."""
    msg = email.message_from_bytes(raw)
    if msg.get_content_type() != "multipart/signed":
        return raw
    parts = msg.get_payload()
    if not parts:
        raise SiteError("S/MIME message carries no signed payload")
    return parts[0].as_bytes()


def _listing_fields(part: email.message.Message) -> email.message.Message:
    """Re-read a directory-listing part's fields.

    Each part begins with a blank line, so a MIME parser sees no headers and
    files the `URL:` / `NAME:` / ... lines as the body. Parse that body as the
    header block it actually is.
    """
    if part.keys():
        return part
    body = part.get_payload()
    if not isinstance(body, str):
        return part
    return email.message_from_string(body.lstrip("\r\n"))


def parse_listing(raw: bytes, source_url: str) -> Listing:
    """Parse a multipart/x-directory2 document, signed or not."""
    msg = email.message_from_bytes(_strip_smime(raw))
    if "x-directory" not in msg.get_content_type():
        raise SiteError(
            "%s is not a BigFix directory listing (Content-Type: %s). "
            "Is this really a site gather URL?" % (source_url, msg.get_content_type()))

    version_hdr = msg.get("Version")
    full = msg.get("FullSiteURL") or ""
    if version_hdr is None:
        raise SiteError("%s has no Version header" % source_url)
    try:
        version = int(version_hdr.strip())
    except ValueError as exc:
        raise SiteError("%s has a non-numeric Version %r"
                        % (source_url, version_hdr)) from exc

    if full:
        base = full.rsplit("/", 1)[0] + "/"
    else:
        base = source_url.rsplit("/", 1)[0] + "/"

    entries: list[Entry] = []
    for raw_part in msg.get_payload():
        if not isinstance(raw_part, email.message.Message):
            continue
        part = _listing_fields(raw_part)
        url = (part.get("URL") or "").strip()
        name = (part.get("NAME") or "").strip()
        if not name:
            continue
        hashinfo = (part.get("HASHINFO") or "").strip()
        sha256 = ""
        if hashinfo.lower().startswith("sha256,"):
            sha256 = hashinfo.split(",", 1)[1].strip()
        try:
            size = int((part.get("SIZE") or "0").strip())
        except ValueError:
            size = 0
        entries.append(Entry(
            name=urllib.parse.unquote(name),
            url=url or urllib.parse.urljoin(base, name),
            kind=(part.get("TYPE") or "FILE").strip().upper(),
            size=size,
            modified=(part.get("MODIFIED") or "").strip(),
            sha1=(part.get("HASH") or "").strip(),
            sha256=sha256,
        ))
    if not entries:
        raise SiteError("%s lists no files" % source_url)
    return Listing(version=version, base=base, entries=tuple(entries))


def rebase(base: str, version: int) -> str:
    """Point a versioned site base URL at a different version.

    >>> rebase("http://h/bfsites/bessupport_1522/", 7)
    'http://h/bfsites/bessupport_7/'
    """
    m = re.match(r"^(?P<head>.*/)(?P<site>[^/]+)_(?P<ver>\d+)/$", base)
    if not m:
        raise SiteError(
            "cannot retarget %r to version %d: the base URL does not end in "
            "<sitename>_<version>/" % (base, version))
    return "%s%s_%d/" % (m.group("head"), m.group("site"), version)


def load_listing(fetch: Fetcher, gather_url: str, version: int | None) -> Listing:
    """The directory listing for one version of one site.

    The gather CGI only ever describes the current version, so for anything
    else we re-point its FullSiteURL at the requested version and read that
    version's own __dirlist.
    """
    latest = parse_listing(fetch.get(gather_url), gather_url)
    if version is None or version == latest.version:
        return latest
    base = rebase(latest.base, version)
    url = base + "__dirlist"
    raw = fetch.get(url, allow_404=True)
    if raw is None:
        raise SiteError(
            "version %d of this site is not on the server (%s returned 404). "
            "The current version is %d." % (version, url, latest.version))
    listing = parse_listing(raw, url)
    if listing.version != version:
        raise SiteError("%s reports version %d, not the requested %d"
                        % (url, listing.version, version))
    return listing


# --------------------------------------------------------------------------
# the __fullsite container
# --------------------------------------------------------------------------

def inflate_container(raw: bytes, what: str) -> bytes:
    """Unwrap the `##SC001` zlib container BigFix uses for bulk site data."""
    if not raw.startswith(SC_MAGIC):
        raise SiteError("%s does not start with the %r container magic"
                        % (what, SC_MAGIC.decode("ascii", "replace")))
    # 8 bytes magic, then a uint32 whose meaning is not established, then zlib.
    try:
        return zlib.decompressobj().decompress(raw[len(SC_MAGIC) + 4:])
    except zlib.error as exc:
        raise SiteError("%s: container payload did not inflate: %s"
                        % (what, exc)) from exc


def iter_container_records(blob: bytes, what: str) -> Iterator[tuple[str, str, bytes]]:
    """Yield (name, modified, body) from an inflated __fullsite stream."""
    i = 0
    n = len(blob)
    while i < n:
        if blob[i] != RECORD_MARK:
            raise SiteError("%s: bad record marker 0x%02x at offset %d"
                            % (what, blob[i], i))
        if i + 2 > n:
            raise SiteError("%s: truncated record header at offset %d" % (what, i))
        namelen = blob[i + 1]
        if namelen == 0:          # "_\0" terminates the stream
            return
        j = i + 2 + namelen
        if j + 1 > n:
            raise SiteError("%s: truncated name at offset %d" % (what, i))
        name = blob[i + 2:j - 1].decode("windows-1252")   # drop the NUL
        datelen = blob[j]
        modified = blob[j + 1:j + 1 + datelen].decode("windows-1252")
        j += 1 + datelen
        if j + 4 > n:
            raise SiteError("%s: truncated size field for %r" % (what, name))
        size = struct.unpack_from("<I", blob, j)[0]
        j += 4
        if j + size > n:
            raise SiteError("%s: record %r claims %d bytes but only %d remain"
                            % (what, name, size, n - j))
        yield name, modified, blob[j:j + size]
        i = j + size


def load_client_files(fetch: Fetcher, listing: Listing) -> dict[str, bytes]:
    """Every TYPE=FILE body, in one request, via __fullsite."""
    url = listing.base + "__fullsite"
    blob = inflate_container(fetch.get(url), url)
    files = {name: body for name, _m, body in iter_container_records(blob, url)}

    expected = {e.name for e in listing.by_kind("FILE")}
    missing = expected - set(files)
    if missing:
        # Rare, but fall back rather than silently drop content.
        fetch.note("note: %d client file(s) absent from __fullsite; "
                   "fetching individually" % len(missing))
        urls = {urllib.parse.urljoin(listing.base, urllib.parse.quote(n)): n
                for n in sorted(missing)}
        for u, body in fetch.get_many(list(urls)).items():
            files[urls[u]] = body
    return files


# --------------------------------------------------------------------------
# the __diffsite<N> delta
# --------------------------------------------------------------------------

DIFF_PREFIX = "__dif_"
OP_INSERT = 1
OP_DELETE = 2
OP_COPY = 4
OP_NAMES = {OP_INSERT: "insert", OP_DELETE: "delete", OP_COPY: "copy"}


def iter_delta_ops(delta: bytes, what: str) -> Iterator[tuple[int, int, bytes]]:
    """Yield (op, count, literal) from one `__dif_` record body.

    `literal` is empty except on insert. The opcode byte packs the operation
    in its high nibble and the operand width in its low nibble; the operand
    is little-endian.

    >>> list(iter_delta_ops(bytes([0x41, 5, 0x21, 2, 0x11, 1, 0x58]), "t"))
    [(4, 5, b''), (2, 2, b''), (1, 1, b'X')]
    >>> list(iter_delta_ops(bytes([0x42, 0x90, 0x01]), "t"))
    [(4, 400, b'')]
    """
    i = 0
    n = len(delta)
    while i < n:
        op = delta[i] >> 4
        width = delta[i] & 0x0F
        i += 1
        if op not in OP_NAMES:
            raise SiteError("%s: unknown delta opcode 0x%02x at offset %d"
                            % (what, delta[i - 1], i - 1))
        if i + width > n:
            raise SiteError("%s: truncated %s operand at offset %d"
                            % (what, OP_NAMES[op], i - 1))
        count = int.from_bytes(delta[i:i + width], "little")
        i += width
        if op == OP_INSERT:
            if i + count > n:
                raise SiteError("%s: insert of %d bytes runs past the end of "
                                "the record" % (what, count))
            yield op, count, delta[i:i + count]
            i += count
        else:
            yield op, count, b""


def apply_delta(delta: bytes, old: bytes, what: str) -> bytes:
    """Rebuild a file from its predecessor and one `__dif_` record."""
    out = bytearray()
    pos = 0
    for op, count, literal in iter_delta_ops(delta, what):
        if op == OP_COPY:
            if pos + count > len(old):
                raise SiteError("%s: copy of %d bytes at offset %d runs past "
                                "the end of the %d-byte source; is this delta "
                                "for a different version?"
                                % (what, count, pos, len(old)))
            out += old[pos:pos + count]
            pos += count
        elif op == OP_DELETE:
            pos += count
        else:
            out += literal
    if pos > len(old):
        raise SiteError("%s: delta consumed %d bytes of a %d-byte source"
                        % (what, pos, len(old)))
    return bytes(out)


@dataclasses.dataclass
class DeltaStat:
    """What one record of a __diffsite says about a single client file."""
    name: str
    whole: bool                # a full body rather than a delta
    edits: int = 0             # insert/delete pairs, i.e. changed regions
    copied: int = 0
    inserted: int = 0
    deleted: int = 0
    inserts: tuple[bytes, ...] = ()

    @property
    def old_size(self) -> int:
        return self.copied + self.deleted

    @property
    def new_size(self) -> int:
        return self.copied + self.inserted


def summarize_delta(name: str, body: bytes, whole: bool,
                    keep_inserts: bool = False) -> DeltaStat:
    """Measure one record without rebuilding the file it describes."""
    if whole:
        return DeltaStat(name=name, whole=True, inserted=len(body))
    stat = DeltaStat(name=name, whole=False)
    literals: list[bytes] = []
    pending = False
    for op, count, literal in iter_delta_ops(body, name):
        if op == OP_COPY:
            stat.copied += count
            pending = False
        else:
            if not pending:
                stat.edits += 1
                pending = True
            if op == OP_DELETE:
                stat.deleted += count
            else:
                stat.inserted += count
                if keep_inserts:
                    literals.append(literal)
    stat.inserts = tuple(literals)
    return stat


def diffsite_url(base: str, from_version: int) -> str:
    """The delta that carries a site from `from_version` to `base`'s version.

    >>> diffsite_url("http://h/bfsites/bessupport_1522/", 1515)
    'http://h/bfsites/bessupport_1522/__diffsite1515'
    """
    return "%s__diffsite%d" % (base, from_version)


def advertised_diff_versions(difflist: str | None, version: int) -> list[int]:
    """Versions the listing says it can carry forward to `version`.

    `SiteDiffList` is one flag per version for the versions immediately
    before this one. Which end is oldest has not been established -- every
    list seen in the wild was all ones -- so this returns the whole window
    and the flags only narrow it when some are off.

    >>> advertised_diff_versions("1111111", 1522)
    [1515, 1516, 1517, 1518, 1519, 1520, 1521]
    >>> advertised_diff_versions(None, 1522)
    []
    """
    if not difflist:
        return []
    span = len(difflist)
    return [version - span + i for i in range(span) if difflist[i] == "1"]


def load_diffsite(fetch: Fetcher, base: str, from_version: int,
                  target_version: int) -> dict[str, tuple[bool, bytes]]:
    """Read one __diffsite record stream: name -> (is_whole_body, bytes)."""
    url = diffsite_url(base, from_version)
    raw = fetch.get(url, allow_404=True)
    if raw is None:
        raise SiteError(
            "the server has no delta from version %d to version %d (%s "
            "returned 404). Only the most recent few versions keep one."
            % (from_version, target_version, url))
    blob = inflate_container(raw, url)
    out: dict[str, tuple[bool, bytes]] = {}
    for name, _modified, body in iter_container_records(blob, url):
        if name.startswith(DIFF_PREFIX):
            out[name[len(DIFF_PREFIX):]] = (False, body)
        else:
            out[name] = (True, body)
    return out


# --------------------------------------------------------------------------
# FXF -> BES XML
# --------------------------------------------------------------------------

def iso_period(raw: str | None, snap: bool, warn: list[str]) -> str | None:
    """Convert a BigFix `H:M:S` evaluation period to an ISO-8601 duration.

    digest.xsd only accepts a fixed set of durations, so a value outside it is
    snapped down to the nearest legal one unless `snap` is False.

    >>> iso_period("0:15:0", True, [])
    'PT15M'
    >>> iso_period("672:0:0", True, [])
    'P28D'
    >>> iso_period("0:0:1", False, [])
    'PT1S'
    """
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return None
    bits = raw.split(":")
    if len(bits) != 3 or not all(b.strip().isdigit() for b in bits):
        warn.append("unparseable evaluation period %r, left out" % raw)
        return None
    h, m, s = (int(b) for b in bits)
    total = h * 3600 + m * 60 + s
    for secs, literal in LEGAL_PERIODS:
        if secs == total:
            return literal
    if not snap:
        return _exact_iso(total)
    best = LEGAL_PERIODS[0][1]
    for secs, literal in LEGAL_PERIODS:
        if secs <= total:
            best = literal
        else:
            break
    warn.append("evaluation period %s (%ds) is not one digest.xsd allows; "
                "wrote %s" % (raw, total, best))
    return best


def _exact_iso(total: int) -> str:
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    out = "P" + ("%dD" % days if days else "")
    tail = ("%dH" % hours if hours else "") + ("%dM" % mins if mins else "") \
        + ("%dS" % secs if secs else "")
    if tail:
        out += "T" + tail
    return out if out != "P" else "PT0S"


def iso_date(raw: str | None) -> str | None:
    """`14 Oct 2024` -> `2024-10-14`; anything else -> None.

    >>> iso_date("09 Jun 2008")
    '2008-06-09'
    >>> iso_date("<Unspecified>") is None
    True
    """
    if not raw:
        return None
    m = re.match(r"^\s*(\d{1,2})\s+([A-Za-z]{3})[a-z]*\s+(\d{4})\s*$", raw)
    if not m or m.group(2).title() not in MONTHS:
        return None
    return "%s-%02d-%02d" % (m.group(3), MONTHS[m.group(2).title()], int(m.group(1)))


def safe_filename(name: str, fallback: str = "untitled") -> str:
    """A filename that survives Windows, git and a 255-byte path component."""
    cleaned = _BAD_FILENAME.sub("_", name).strip().rstrip(".")
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        cleaned = fallback
    return cleaned[:150]


def _text(payload) -> str:
    return payload if isinstance(payload, str) else str(payload)


def split_description(html: str) -> tuple[str, dict[str, dict[str, str]]]:
    """Split a compiled fixlet body back into Description + action descriptions.

    The propagation tool renders `<Description>` into a
    StartBESFixletMessage/EndBESFixletMessage block and each action's
    PreLink/Link/PostLink into a marked group inside StartFixletButtonArea.
    Groups whose anchor is `cid:ActionN` belong to that action. Groups with an
    ordinary href are author HTML with no action behind them; they are kept on
    the end of the Description so nothing is lost, which is faithful in content
    but not necessarily in the original position.
    """
    msg = ""
    m = re.search(r"<!--\s*StartBESFixletMessage\s*-->(.*?)<!--\s*EndBESFixletMessage\s*-->",
                  html, re.S)
    if m:
        msg = m.group(1)
    else:
        # No markers: everything before the button area is the description.
        cut = html.find("<!-- StartFixletButtonArea -->")
        msg = html if cut < 0 else html[:cut]

    actions: dict[str, dict[str, str]] = {}
    extra: list[str] = []
    start = html.find("<!-- StartFixletButtonArea -->")
    if start >= 0:
        end = html.find("<!-- EndFixletButtonArea -->", start)
        area = html[start:end if end >= 0 else len(html)]
        for g in _LINK_GROUP.finditer(area):
            href = re.search(r'href="([^"]*)"', g.group("anchor"))
            target = href.group(1) if href else ""
            if target.startswith("cid:"):
                actions[target[4:]] = {
                    "PreLink": g.group("pre"),
                    "Link": g.group("link"),
                    "PostLink": g.group("post"),
                }
            else:
                extra.append(g.group(0))
    if extra:
        msg = msg.rstrip() + "\n" + "\n".join(extra)
    return msg, actions


def _cdata(value: str) -> str:
    """Wrap text as CDATA, splitting any literal `]]>` so it stays well formed."""
    if not value:
        return ""
    if "<" not in value and "&" not in value and "]]>" not in value:
        return escape(value)
    return "<![CDATA[" + value.replace("]]>", "]]]]><![CDATA[>") + "]]>"


def _elem(tag: str, value: str | None, indent: str, cdata: bool = False) -> str:
    if value is None:
        return ""
    body = _cdata(value) if cdata else escape(value)
    return "%s<%s>%s</%s>\n" % (indent, tag, body, tag)


def _parse_wrapped_xml(raw: str, tag: str) -> list[email.message.Message]:
    """The SuccessCriteria / ActionSettings headers carry a little XML document."""
    import xml.etree.ElementTree as ET
    try:
        return [ET.fromstring(raw)]
    except ET.ParseError:
        return []


def fixlet_to_bes(part: email.message.Message, warn: list[str]) -> tuple[str, str, str]:
    """Render one `multipart/related` content item as a .bes document.

    Returns (fixlet_id, title, xml).
    """
    import xml.etree.ElementTree as ET

    title = (part.get("Subject") or "").strip()
    fid = (part.get("X-Fixlet-ID") or "").strip()
    ftype = (part.get("X-Fixlet-Type") or "Fixlet").strip() or "Fixlet"
    if ftype not in ("Fixlet", "Task", "Analysis", "Baseline", "ComputerGroup"):
        warn.append("fixlet %s has unknown X-Fixlet-Type %r; wrote it as Fixlet"
                    % (fid or "?", ftype))
        ftype = "Fixlet"

    relevances = [v.strip() for v in part.get_all("X-Relevant-When", []) if v.strip()]
    if not relevances:
        relevances = ["true"]

    html = ""
    action_parts: list[tuple[str, email.message.Message]] = []
    analysis_props: list[email.message.Message] = []
    for sub in part.get_payload():
        if not isinstance(sub, email.message.Message):
            continue
        ctype = sub.get_content_type()
        cid = (sub.get("Content-id") or "").strip()
        if ctype == "text/html" and not html:
            html = _text(sub.get_payload())
        elif ctype == "application/x-bigfix-analysis-template":
            # The template's own Content-Type sits in its body, not in its
            # headers, so the outer parse leaves it as flat text.
            body = sub.get_payload()
            nested = (email.message_from_string(body.lstrip("\r\n"))
                      if isinstance(body, str) else sub)
            for leaf in _walk(nested):
                if leaf.get_content_type() == "application/x-bigfix-itclient-property":
                    analysis_props.append(leaf)
        elif cid:
            action_parts.append((cid, sub))

    description, action_desc = split_description(html)

    # SuccessCriteria / ActionSettings arrive as per-action XML snippets.
    criteria: dict[str, ET.Element] = {}
    for raw in part.get_all("SuccessCriteria", []):
        for node in _parse_wrapped_xml(raw, "ActionSuccessCriteria"):
            cid = node.get("ContentID") or "Action1"
            found = node.find("SuccessCriteria")
            if found is not None:
                criteria[cid] = found
    settings: dict[str, ET.Element] = {}
    for raw in part.get_all("ActionSettings", []):
        for node in _parse_wrapped_xml(raw, "ActionSettings"):
            cid = node.get("ContentID") or "Action1"
            found = node.find("Settings")
            if found is not None:
                settings[cid] = found

    default_action = (part.get("X-Fixlet-Default-Action") or "").strip()

    out = ['<?xml version="1.0" encoding="UTF-8"?>\n']
    out.append('<BES xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
               'xsi:noNamespaceSchemaLocation="BES.xsd">\n')
    out.append("\t<%s>\n" % ftype)
    out.append(_elem("Title", title or ("Fixlet %s" % fid), "\t\t"))
    out.append("\t\t<Description>%s</Description>\n" % _cdata(description))
    for rel in relevances:
        out.append("\t\t<Relevance>%s</Relevance>\n" % _cdata(rel))

    out.append(_elem("Category", (part.get("X-Fixlet-Category") or "").strip(), "\t\t"))

    dl = (part.get("X-Fixlet-Download-Size") or "").strip()
    if dl.isdigit():
        out.append(_elem("DownloadSize", dl, "\t\t"))

    out.append(_elem("Source", (part.get("X-Fixlet-Source") or "").strip(), "\t\t"))
    out.append(_elem("SourceID", (part.get("X-Fixlet-Source-ID") or "").strip(), "\t\t"))
    srd = iso_date(part.get("X-Fixlet-Source-Release-Date"))
    if srd:
        out.append(_elem("SourceReleaseDate", srd, "\t\t"))
    out.append(_elem("SourceSeverity",
                     (part.get("X-Fixlet-Source-Severity") or "").strip(), "\t\t"))
    out.append(_elem("CVENames", (part.get("X-Fixlet-CVE") or "").strip(), "\t\t"))
    out.append(_elem("SANSID", (part.get("X-Fixlet-SANS") or "").strip(), "\t\t"))

    # Everything the schema has no element for round-trips as a MIMEField, which
    # is how the propagation tool turns it back into a header.
    for key in part.keys():
        if key.lower() in MAPPED_HEADERS:
            continue
        for value in part.get_all(key, []):
            out.append("\t\t<MIMEField>\n")
            out.append(_elem("Name", key.lower(), "\t\t\t"))
            out.append(_elem("Value", value.strip(), "\t\t\t", cdata=True))
            out.append("\t\t</MIMEField>\n")

    if ftype == "Analysis":
        for prop in analysis_props:
            attrs = ' Name=%s ID=%s' % (
                quoteattr((prop.get("Subject") or "").strip()),
                quoteattr((prop.get("X-Property-ID") or "1").strip()))
            period = iso_period(prop.get("X-Relevance-Evaluation-Period"), True, warn)
            if period:
                attrs += " EvaluationPeriod=%s" % quoteattr(period)
            out.append("\t\t<Property%s>%s</Property>\n"
                       % (attrs, _cdata(_text(prop.get_payload()).strip())))
    else:
        # BES.xsd puts DefaultAction ahead of the Action list, whichever
        # Content-id the propagated fixlet nominated.
        ordered = sorted(action_parts, key=lambda ca: ca[0] != default_action)
        for cid, sub in ordered:
            tag = "DefaultAction" if cid == default_action else "Action"
            out.append("\t\t<%s ID=%s>\n" % (tag, quoteattr(cid)))
            desc = action_desc.get(cid)
            if desc:
                out.append("\t\t\t<Description>\n")
                for field in ("PreLink", "Link", "PostLink"):
                    out.append(_elem(field, desc[field], "\t\t\t\t", cdata=True))
                out.append("\t\t\t</Description>\n")
            mime = sub.get_content_type()
            # Preserve the header's original casing where we can.
            raw_ct = (sub.get("Content-Type") or mime).split(";")[0].strip()
            out.append("\t\t\t<ActionScript MIMEType=%s>%s</ActionScript>\n"
                       % (quoteattr(raw_ct), _cdata(_text(sub.get_payload()))))
            crit = criteria.get(cid)
            if crit is not None:
                opt = crit.get("Option")
                attr = " Option=%s" % quoteattr(opt) if opt else ""
                out.append("\t\t\t<SuccessCriteria%s>%s</SuccessCriteria>\n"
                           % (attr, _cdata((crit.text or "").strip())))
            setting = settings.get(cid)
            if setting is not None:
                body = ET.tostring(setting, encoding="unicode").strip()
                out.append("\t\t\t%s\n" % body)
            out.append("\t\t</%s>\n" % tag)

    out.append("\t</%s>\n" % ftype)
    out.append("</BES>\n")
    return fid, title, "".join(out)


def _walk(part: email.message.Message) -> Iterator[email.message.Message]:
    yield part
    if part.is_multipart():
        for child in part.get_payload():
            if isinstance(child, email.message.Message):
                yield from _walk(child)


def digest_xml(part: email.message.Message, snap: bool, warn: list[str]) -> str:
    """Render a digest's headers as a digest.xml document."""
    out = ['<?xml version="1.0" encoding="UTF-8"?>\n', "<Digest>\n"]
    rels = [v.strip() for v in part.get_all("X-Relevant-When", []) if v.strip()]
    if rels:
        joined = rels[0] if len(rels) == 1 else " AND ".join("(%s)" % r for r in rels)
        out.append("  <Relevance>%s</Relevance>\n" % _cdata(joined))
    period = iso_period(part.get("X-Relevance-Evaluation-Period"), snap, warn)
    if period:
        out.append("  <DigestRelevanceEvaluationPeriod>%s</DigestRelevanceEvaluationPeriod>\n"
                   % period)
    child = iso_period(part.get("X-Relevance-Child-Evaluation-Period"), snap, warn)
    if child:
        out.append("  <ChildEvaluationPeriod>%s</ChildEvaluationPeriod>\n" % child)
    out.append("</Digest>\n")
    return "".join(out)


def site_xml(relevance: str | None) -> str:
    out = ['<?xml version="1.0" encoding="UTF-8"?>\n']
    if relevance is None:
        out.append("<!--\n")
        out.append("  No site-level relevance was recoverable from the gathered site.\n")
        out.append("  A gathered site carries relevance on each digest, not on the site,\n")
        out.append("  so site.xml is written empty unless the hoist-site-relevance\n")
        out.append("  option finds a clause shared by every top-level digest.\n")
        out.append("-->\n")
        out.append("<Site>\n</Site>\n")
    else:
        out.append("<Site>\n")
        out.append("  <Relevance>%s</Relevance>\n" % _cdata(relevance))
        out.append("</Site>\n")
    return "".join(out)


SITE_CONFIG = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<SiteConfig>\n"
    "  <BesFileDir>Fixlets</BesFileDir>\n"
    "  <NonClientFilesDir>NonClientFiles</NonClientFilesDir>\n"
    "  <OtherFilesDir>OtherFiles</OtherFilesDir>\n"
    "</SiteConfig>\n"
)


# --------------------------------------------------------------------------
# building the source tree
# --------------------------------------------------------------------------

@dataclasses.dataclass
class Tree:
    """The source layout as a path -> bytes map, before anything is written."""
    files: dict[str, bytes] = dataclasses.field(default_factory=dict)
    warnings: list[str] = dataclasses.field(default_factory=list)
    version: int = 0
    gather_url: str = ""

    def add(self, path: str, data: bytes | str) -> None:
        if isinstance(data, str):
            # The repo keeps .bes and friends as UTF-8 with CRLF.
            data = data.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        if path in self.files:
            self.warnings.append("two items both want %s; kept the first" % path)
            return
        self.files[path] = data


def _unique(path: str, taken: set[str]) -> str:
    if path not in taken:
        return path
    stem, ext = os.path.splitext(path)
    for n in range(2, 1000):
        candidate = "%s (%d)%s" % (stem, n, ext)
        if candidate not in taken:
            return candidate
    raise SiteError("cannot find a free filename for %s" % path)


def unpack_digest(part: email.message.Message, dirpath: str, tree: Tree,
                  snap: bool) -> None:
    """Write one digest directory: its digest.xml, its .bes files, its children."""
    tree.add(posixpath.join(dirpath, "digest.xml"),
             digest_xml(part, snap, tree.warnings))
    taken: set[str] = set()
    for child in part.get_payload():
        if not isinstance(child, email.message.Message):
            continue
        # multipart/digest wraps each member in message/rfc822.
        inner = child
        while inner.get_content_type() == "message/rfc822":
            payload = inner.get_payload()
            if not payload or not isinstance(payload[0], email.message.Message):
                break
            inner = payload[0]

        ctype = inner.get_content_type()
        if ctype == "multipart/digest":
            name = safe_filename((inner.get("Subject") or "digest").strip(), "digest")
            unpack_digest(inner, posixpath.join(dirpath, name), tree, snap)
        elif ctype == "multipart/related":
            fid, title, xml = fixlet_to_bes(inner, tree.warnings)
            if not fid:
                tree.warnings.append(
                    "%r in %s has no X-Fixlet-ID; BigFix will not gather a .bes "
                    "without a numeric prefix" % (title, dirpath))
                base = safe_filename(title, "untitled")
            else:
                base = "%s- %s" % (fid, safe_filename(title, "untitled"))
            path = _unique(posixpath.join(dirpath, base + ".bes"), taken)
            taken.add(path)
            tree.add(path, xml)
        else:
            tree.warnings.append("skipped an unexpected %s part in %s"
                                 % (ctype, dirpath))


def hoist_common_relevance(fxf_msgs: Sequence[email.message.Message]) -> str | None:
    """A relevance clause every top-level digest carries is really site-level."""
    if len(fxf_msgs) < 2:
        return None
    sets = []
    for msg in fxf_msgs:
        sets.append({v.strip() for v in msg.get_all("X-Relevant-When", []) if v.strip()})
    common = set.intersection(*sets) if sets else set()
    if len(common) != 1:
        return None
    return next(iter(common))


def build_tree(listing: Listing, client_files: dict[str, bytes],
               nonclient_files: dict[str, bytes], gather_url: str,
               snap: bool, hoist: bool) -> Tree:
    tree = Tree(version=listing.version, gather_url=gather_url)

    fxf: list[tuple[str, email.message.Message]] = []
    for entry in listing.by_kind("FILE"):
        body = client_files.get(entry.name)
        if body is None:
            tree.warnings.append("no content for client file %r" % entry.name)
            continue
        if entry.is_fxf:
            fxf.append((entry.name, email.message_from_bytes(body)))
        else:
            tree.add(posixpath.join("OtherFiles", safe_filename(entry.name)), body)

    common = hoist_common_relevance([m for _n, m in fxf]) if hoist else None
    tree.add("site.xml", site_xml(common))
    tree.add("siteConfig.xml", SITE_CONFIG)

    for name, msg in fxf:
        if msg.get_content_type() != "multipart/digest":
            tree.warnings.append("%s is not a multipart/digest; skipped" % name)
            continue
        subject = (msg.get("Subject") or "").strip()
        stem = os.path.splitext(name)[0]
        if subject and subject != stem:
            tree.warnings.append(
                "%s carries Subject %r; used the filename for the directory"
                % (name, subject))
        if common:
            # Already written into site.xml; drop it from the digest.
            keep = [v for v in msg.get_all("X-Relevant-When", []) if v.strip() != common]
            del msg["X-Relevant-When"]
            for v in keep:
                msg["X-Relevant-When"] = v
        unpack_digest(msg, posixpath.join("Fixlets", safe_filename(stem)), tree, snap)

    for name, body in nonclient_files.items():
        tree.add(posixpath.join("NonClientFiles", safe_filename(name)), body)
    return tree


def write_tree(tree: Tree, outdir: str, force: bool) -> int:
    if os.path.exists(outdir) and os.listdir(outdir) and not force:
        raise SiteError("%s already exists and is not empty; pass --force to "
                        "write into it anyway" % outdir)
    for path, data in sorted(tree.files.items()):
        full = os.path.join(outdir, *path.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
    return len(tree.files)


# --------------------------------------------------------------------------
# diff
# --------------------------------------------------------------------------

@dataclasses.dataclass
class Side:
    """One side of a diff: the rendered tree plus the raw NonClientFile hashes."""
    label: str
    version: int
    tree_files: dict[str, bytes]
    nonclient: dict[str, str]          # name -> sha256 (or size/mtime token)
    nonclient_exact: bool
    warnings: list[str]


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_side(fetch: Fetcher, gather_url: str, version: int | None,
              snap: bool, hoist: bool, deep: bool) -> Side:
    listing = load_listing(fetch, gather_url, version)
    fetch.note("  %s v%d: reading __fullsite" % (_site_label(gather_url), listing.version))
    client = load_client_files(fetch, listing)
    tree = build_tree(listing, client, {}, gather_url, snap, hoist)

    ncf = listing.by_kind("NONCLIENTFILE")
    exact = all(e.sha256 for e in ncf)
    if deep or not exact:
        fetch.note("  %s v%d: hashing %d NonClientFiles"
                   % (_site_label(gather_url), listing.version, len(ncf)))
        urls = {urllib.parse.urljoin(listing.base, urllib.parse.quote(e.name)): e.name
                for e in ncf}
        bodies = fetch.get_many(list(urls))
        hashes = {urls[u]: _digest(b) for u, b in bodies.items()}
        exact = True
    else:
        hashes = {e.name: e.sha256 for e in ncf}
    return Side(label=_site_label(gather_url), version=listing.version,
                tree_files=tree.files, nonclient=hashes, nonclient_exact=exact,
                warnings=tree.warnings)


def _site_label(gather_url: str) -> str:
    return gather_url.rstrip("/").rsplit("/", 1)[-1] or gather_url


def _classify(a: dict[str, str], b: dict[str, str]) -> tuple[list[str], list[str], list[str]]:
    new = sorted(set(b) - set(a))
    deleted = sorted(set(a) - set(b))
    modified = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    return new, modified, deleted


def _bucket(path: str) -> str:
    if path == "site.xml":
        return "site.xml"
    if path == "siteConfig.xml":
        return "siteConfig.xml"
    if path.endswith("/digest.xml"):
        return "digest.xml"
    if path.startswith("Fixlets/"):
        return "Fixlet"
    if path.startswith("OtherFiles/"):
        return "OtherFile"
    return "other"


ORDER = ("Fixlet", "digest.xml", "site.xml", "siteConfig.xml",
         "OtherFile", "NonClientFile", "other")


def run_diff(a: Side, b: Side) -> int:
    ha = {p: _digest(d) for p, d in a.tree_files.items()}
    hb = {p: _digest(d) for p, d in b.tree_files.items()}
    buckets: dict[str, dict[str, list[str]]] = {
        k: {"New": [], "Modified": [], "Deleted": []} for k in ORDER}

    new, modified, deleted = _classify(ha, hb)
    for label, paths in (("New", new), ("Modified", modified), ("Deleted", deleted)):
        for p in paths:
            buckets[_bucket(p)][label].append(p)

    new, modified, deleted = _classify(a.nonclient, b.nonclient)
    for label, names in (("New", new), ("Modified", modified), ("Deleted", deleted)):
        buckets["NonClientFile"][label].extend(
            "NonClientFiles/%s" % n for n in names)

    print("A: %s version %d" % (a.label, a.version))
    print("B: %s version %d" % (b.label, b.version))
    if not (a.nonclient_exact and b.nonclient_exact):
        print("   (NonClientFile comparison is not exact on one side)")
    print()

    total = 0
    header = "%-14s %7s %9s %8s" % ("", "New", "Modified", "Deleted")
    print(header)
    print("-" * len(header))
    for kind in ORDER:
        rows = buckets[kind]
        counts = [len(rows[k]) for k in ("New", "Modified", "Deleted")]
        total += sum(counts)
        if sum(counts) or kind in ("Fixlet", "digest.xml", "site.xml",
                                   "OtherFile", "NonClientFile"):
            print("%-14s %7d %9d %8d" % (kind, *counts))
    print()

    for kind in ORDER:
        rows = buckets[kind]
        if not any(rows.values()):
            continue
        print("== %s ==" % kind)
        for label in ("New", "Modified", "Deleted"):
            for path in rows[label]:
                print("  %-9s %s" % (label, path))
        print()

    if total == 0:
        print("no differences")
    for w in dict.fromkeys(a.warnings + b.warnings):
        print("warning: %s" % w, file=sys.stderr)
    return 0


# --------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------

def parse_verify(raw: str | None):
    if raw is None or raw == "":
        return True
    low = raw.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return raw


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="site_download.py",
        description="Download a BigFix external site and unpack it into the "
                    "BFPropTool / Repository Site source layout.")
    p.add_argument("--version-info", action="version",
                   version="site_download.py %s" % __version__)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--verify", default=os.environ.get("BES_SSL_VERIFY"),
                        help="true (default), false, or a path to a CA bundle")
    common.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    common.add_argument("--retries", type=int, default=DEFAULT_RETRIES,
                        help="attempts per request on timeouts and 429/5xx "
                             "(default %d)" % DEFAULT_RETRIES)
    common.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                        help="parallel downloads (default %d)" % DEFAULT_WORKERS)
    common.add_argument("--quiet", action="store_true", help="no progress on stderr")
    common.add_argument("--exact-periods", action="store_true",
                        help="write evaluation periods verbatim instead of "
                             "snapping them to a value digest.xsd accepts")
    common.add_argument("--hoist-site-relevance", action="store_true",
                        help="if every top-level digest shares one relevance "
                             "clause, move it into site.xml")

    sub = p.add_subparsers(dest="command", required=True)

    ex = sub.add_parser("export", parents=[common],
                        help="download one version of a site and unpack it")
    ex.add_argument("gather_url", help="e.g. http://sync.bigfix.com/cgi-bin/bfgather/bessupport")
    ex.add_argument("--version", type=int, default=None,
                    help="site version to download (default: the current one)")
    ex.add_argument("-o", "--output", required=True, help="directory to write into")
    ex.add_argument("--force", action="store_true",
                    help="write into a non-empty output directory")
    ex.add_argument("--no-nonclientfiles", action="store_true",
                    help="skip NonClientFiles, which are usually the bulk of a site")
    ex.add_argument("--dry-run", action="store_true",
                    help="report what would be written without downloading bodies "
                         "or writing anything")

    df = sub.add_parser("diff", parents=[common],
                        help="compare two sites, or two versions of one site")
    df.add_argument("gather_url")
    df.add_argument("gather_url2", nargs="?",
                    help="a second site; omit to compare two versions of the first")
    df.add_argument("--version", type=int, default=None, help="version of the first site")
    df.add_argument("--version2", type=int, default=None, help="version of the second site")
    df.add_argument("--deep", action="store_true",
                    help="download NonClientFiles and hash them rather than "
                         "trusting the listing's published SHA-256")
    return p


def do_export(args, fetch: Fetcher) -> int:
    listing = load_listing(fetch, args.gather_url, args.version)
    fetch.note("site version %d, %d files" % (listing.version, len(listing.entries)))

    ncf = listing.by_kind("NONCLIENTFILE")
    ncf_bytes = sum(e.size for e in ncf)
    if args.dry_run:
        files = listing.by_kind("FILE")
        print("would download version %d of %s" % (listing.version, args.gather_url))
        print("  %d client files (%.1f MiB) via %s__fullsite"
              % (len(files), sum(e.size for e in files) / 1048576, listing.base))
        print("  %d .fxf bundles -> Fixlets/" % sum(1 for e in files if e.is_fxf))
        print("  %d other client files -> OtherFiles/"
              % sum(1 for e in files if not e.is_fxf))
        if args.no_nonclientfiles:
            print("  NonClientFiles skipped (--no-nonclientfiles)")
        else:
            print("  %d NonClientFiles (%.1f MiB), one request each"
                  % (len(ncf), ncf_bytes / 1048576))
        print("  -> %s" % os.path.abspath(args.output))
        return 0

    client = load_client_files(fetch, listing)

    nonclient: dict[str, bytes] = {}
    if not args.no_nonclientfiles and ncf:
        fetch.note("downloading %d NonClientFiles (%.1f MiB)"
                   % (len(ncf), ncf_bytes / 1048576))
        urls = {urllib.parse.urljoin(listing.base, urllib.parse.quote(e.name)): e.name
                for e in ncf}
        for url, body in fetch.get_many(list(urls)).items():
            nonclient[urls[url]] = body

    tree = build_tree(listing, client, nonclient, args.gather_url,
                      not args.exact_periods, args.hoist_site_relevance)
    count = write_tree(tree, args.output, args.force)

    bes = sum(1 for p in tree.files if p.endswith(".bes"))
    digests = sum(1 for p in tree.files if p.endswith("/digest.xml"))
    print("version %d -> %s" % (listing.version, os.path.abspath(args.output)))
    print("  %d files: %d .bes, %d digest.xml, %d OtherFiles, %d NonClientFiles"
          % (count, bes, digests,
             sum(1 for p in tree.files if p.startswith("OtherFiles/")),
             sum(1 for p in tree.files if p.startswith("NonClientFiles/"))))
    if args.no_nonclientfiles and ncf:
        print("  (%d NonClientFiles were skipped)" % len(ncf))
    for w in dict.fromkeys(tree.warnings):
        print("warning: %s" % w, file=sys.stderr)
    return 0


def do_diff(args, fetch: Fetcher) -> int:
    snap = not args.exact_periods
    url_a = args.gather_url
    url_b = args.gather_url2 or args.gather_url
    ver_a, ver_b = args.version, args.version2

    if args.gather_url2 is None and ver_a is None and ver_b is None:
        # One site, no versions: current against the one before it.
        latest = parse_listing(fetch.get(url_a), url_a)
        if latest.version < 1:
            raise SiteError("site version is %d; there is no prior version"
                            % latest.version)
        ver_a, ver_b = latest.version - 1, latest.version
        fetch.note("comparing version %d against %d" % (ver_a, ver_b))
    elif args.gather_url2 is None and ver_b is None:
        raise SiteError("comparing one site against itself needs two versions: "
                        "pass --version and --version2, or neither")

    fetch.note("reading A")
    side_a = load_side(fetch, url_a, ver_a, snap, args.hoist_site_relevance, args.deep)
    fetch.note("reading B")
    side_b = load_side(fetch, url_b, ver_b, snap, args.hoist_site_relevance, args.deep)
    rc = run_diff(side_a, side_b)
    fetch.note("downloaded %.1f MiB" % (fetch.bytes_downloaded / 1048576))
    return rc


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    verify = parse_verify(args.verify)
    if verify is False:
        import urllib3  # noqa: PLC0415 - only needed when TLS checks are off
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print("warning: TLS certificate verification is disabled", file=sys.stderr)

    fetch = Fetcher(verify=verify, timeout=args.timeout, retries=args.retries,
                    workers=args.workers, quiet=args.quiet)
    if args.command == "export":
        return do_export(args, fetch)
    return do_diff(args, fetch)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SiteError as err:
        print("error: %s" % err, file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)

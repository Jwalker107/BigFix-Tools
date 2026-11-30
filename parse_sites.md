# `parse_site_listing.py` — decode a client site listing

Decodes the response a BES relay or root returns to a client asking for the
list of sites it may subscribe to, and extracts the signed documents embedded
in it. Works offline from a captured response; `site_listing.bin` in this
directory is the capture the format was worked out from.

The format below was derived by reverse engineering that capture. Nothing here
comes from HCL documentation, so treat the field names as descriptive rather
than official, and see [Unresolved](#unresolved) for what is still guesswork.

## Overview

The response is HTTP/1.1, `Content-Type: application/octet-stream`, chunked
(one 0x1b8f71-byte chunk in this capture). The body is **not** S/MIME — it is a
flat little-endian binary record stream that *embeds* S/MIME documents as
length-prefixed blobs. The body begins at file offset 166; subtract that from
any file offset to get a body offset.

### Primitives

| Type | Encoding |
| --- | --- |
| string | `uint32` byte count + bytes, no NUL terminator, windows-1252 |
| blob | `uint32` byte count + raw S/MIME bytes |
| time | `uint64` **microseconds** since 1970-01-01 UTC |

All integers are little-endian.

## Record layout

Each site is one record. Annotated below using the `BES Support` record from the
capture (body offset 551675, file offset 551841):

```text
01                      record marker
00                      0 = normal site, 1 = the action site
01 00 00 00  x3         site ID, stored three times (1)
00 00 00 00             reserved
0B 00 00 00 "BES Support"    site name
32 00 00 00 "http://sync.bigfix.com/cgi-bin/bfgather/bessupport"   gather URL
0B 00 00 00 "BES Support"    display name
F2 05 00 00  x2         site version (1522), stored twice
01 01                   flags; first byte always 1, second is 0/1 (unidentified)
00 00 00 00             owner name (string; empty here, "mo" on custom sites)
80 80 23 21 A8 02 06 00 modified  = 2023-08-11 16:23:14 UTC
80 80 23 21 A8 02 06 00 gathered  = same
00 00 00 00             reserved
35 56 00 00 <22069 B>   masthead  -- S/MIME, byte-identical to an .efxm file
00 | 00 00              subscription mode | reserved
00 00 00 00             SearchFilter component count
01                      end-of-filter marker
7A 00 00 00 "<?xml ...SearchFilter...>"   the same filter, as XML
<blob> <blob>           signed "Subscribe to Site" / "Unsubscribe from Site" actions
```

The site name is stored twice because the display name can differ — for example
site name `Enterprise Security` displays as `Patches for Windows`, and `BESUEM`
displays as `BigFix Modern Client Management`.

### Subscription mode

Inferred from how the byte correlates with filter contents and action blobs
across all 48 records in the capture; not confirmed against documentation.

| Value | Meaning |
| --- | --- |
| 0 | all computers |
| 1 | not subscribed — always 0 filter components and 0 action blobs |
| 2 | specific computers, specified manually |
| 3 | computers matching a condition |

### SearchFilter components

These are the console's "subscribe by property" rows. They appear twice: once
in binary, then again as XML. The XML is the useful form — the binary decode in
`parse_site_listing.py` was validated by checking every decoded component
against the XML sitting beside it.

```text
uint32 IntegerID, SiteID, AnalysisID, PropertyID    (the <Capability> element)
16 bytes reserved (zero)
uint16 ComparisonID       0 = contains, 2 = equals, 4 = IsTrue (relevance-only)
string SearchText, Relevance, (unused), PropertyName, (unused)
```

A `ComparisonID` of 4 is the `<SearchComponentRelevance Comparison="IsTrue">`
variant: raw relevance, no property, `IntegerID` = 4294967292.

## Two sections

1. **Gathered / external sites** — 40 records in this capture. The action site
   comes first, then BigFix content sites, then `bigfix://` repository sites.
2. **Custom sites** — 8 records, each introduced by the ASCII magic `CSEB`. Same
   tail layout, but no masthead (length 0), an extra site ID / subtype pair up
   front, and a populated owner string. The stream ends with a bare `CSEB`
   followed by 9 zero bytes.

## Usage

```sh
python parse_site_listing.py site_listing.bin [--dump OUTDIR]
```

Prints one block per site. With `--dump` it also writes each masthead as
`.efxm` and each action document as `.smime`. The extracted blobs are ordinary
S/MIME and can be opened directly:

```sh
openssl smime -verify -noverify -inform SMIME -in BES_Support.action0.smime
```

which yields the BES action document — a `multipart/digest` body with the
`X-Relevant-When` / `X-Action-Component-Type` headers you would expect.

## Unresolved

- The second flag byte after the version pair (0 or 1) has no obvious meaning.
- The two unused strings in each SearchFilter component are always empty in this
  capture.
- The subscription-mode values above are inferred, not documented.
- One record (`RepositorySiteExample`) shows mode 1 yet still carries two action
  blobs, so blob attribution at that boundary may be off by one record.

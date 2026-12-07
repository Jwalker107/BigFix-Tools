# `site_download.py` — gather a site, unpack it back to source

Downloads one version of a BigFix external content site and writes it out in
the on-disk layout that BFPropTool and the Repository Site gather take as
input — `Fixlets/` with per-directory `digest.xml`, plus `NonClientFiles/`,
`OtherFiles/`, `site.xml` and `siteConfig.xml`. It also diffs two sites, or two
versions of one site, at that same level.

Nothing here needs a BigFix server, credentials or a console. It talks only to
the content host named in the gather URL.

```sh
# the current version of BES Support, unpacked into out/
python site_download.py export http://sync.bigfix.com/cgi-bin/bfgather/bessupport -o out/

# a specific version
python site_download.py export http://sync.bigfix.com/cgi-bin/bfgather/bessupport --version 1521 -o out/

# what changed in the latest version?
python site_download.py diff http://sync.bigfix.com/cgi-bin/bfgather/bessupport

# two named versions, or two different sites
python site_download.py diff <url> --version 1519 --version2 1522
python site_download.py diff <patch_QA_url> <patch_Production_url>
```

The format notes below were derived by observation against `sync.bigfix.com`.
None of it comes from HCL documentation, so treat the field names as
descriptive, and see [Limits](#limits-and-caveats) for what is best-effort.

## The gather protocol

A gather URL is a CGI that returns a **directory listing**, not content.

```console
$ curl -s http://sync.bigfix.com/cgi-bin/bfgather/bessupport | head -12
MIME-Version: 1.0
Content-Type: multipart/signed; protocol="application/x-pkcs7-signature"; ...

This is an S/MIME signed message

------BCF36E33FD05FFE0BEB0E8ADF9EEF780
MIME-Version: 1.0
Content-Type: multipart/x-directory2; boundary="AHBDE,1J.xDfo)PhSY_3TVQw96AyE)'B"
FullSiteURL: http://sync.bigfix.com/bfsites/bessupport_1522/__fullsite
FullSiteURLSize: 1958235
SiteDiffBaseURL: http://sync.bigfix.com/bfsites/bessupport_1522/__diffsite
SiteDiffList: 1111111
Version: 1522
```

Inside the signature is a `multipart/x-directory2` document: one part per file.
Each part begins with a blank line, so its fields are technically a body rather
than MIME headers — a parser has to re-read them.

```text
URL: http://sync.bigfix.com/bfsites/bessupport_1522/Analysis.fxf
NAME: Analysis.fxf
MODIFIED: Mon, 28 Sep 2026 12:45:01 +0000
SIZE: 81211
TYPE: FILE
HASH: 7fb17ccb24ab6ce7106f4da13ca8da8d2fcc9031
HASHINFO: sha256,a15f4b69a0e055f7aeb526b9326e383744d7c6f789bfb04566b93c70b94e70a4
```

`NAME` is URL-encoded. `TYPE` is the split this tool needs:

| TYPE | Who gathers it | Unpacks to |
| --- | --- | --- |
| `FILE` | clients | `Fixlets/` (the `.fxf` bundles) and `OtherFiles/` (everything else) |
| `NONCLIENTFILE` | the root server only | `NonClientFiles/` |

### The four well-known URLs

Everything lives under `<host>/bfsites/<sitename>_<version>/`, which is the
directory part of `FullSiteURL`. Four names in it are not site content:

| Name | What it is |
| --- | --- |
| `__dirlist` | the same directory listing, unsigned, **for that version** |
| `__sdirlist` | the signed form — byte-identical to what the gather CGI returns |
| `__sdirlistc` | the signed form, in the `##SC001` container below |
| `__fullsite` | every `TYPE=FILE` body in one download |
| `__diffsite<N>` | a binary delta from version `N` to this version |

`__dirlist` is what makes an arbitrary-version download possible: the gather
CGI only ever describes the current version, so for anything else the tool
re-points `FullSiteURL` at the version asked for and reads that version's own
`__dirlist`.

`__diffsite<N>` is a compact opcode-based delta. This tool does not use it —
comparing two `__dirlist` documents is simpler and exact.

### The `##SC001` container

`__fullsite` and `__sdirlistc` share one container:

```text
"##SC001\0"      8 bytes of magic
<uint32>         purpose not established; not a length or a CRC32 of the payload
<zlib stream>    the payload
```

Inflated, `__fullsite` is a flat record stream — no header, no index:

```text
0x5f                    record marker
<uint8>                 name length, counting the NUL
<name> 0x00             file name, windows-1252, NUL-terminated
<uint8>                 date length
<date>                  RFC 822 modification time, no NUL
<uint32>                body length, little-endian
<body>                  the file
...
0x5f 0x00               end of stream
```

For BES Support 1522 that is 128 records — exactly the set of `TYPE=FILE`
entries in the listing, confirmed name for name. `NONCLIENTFILE` entries are
**not** in `__fullsite`; they have to be fetched one at a time, and on a content
site they are usually the bulk of the bytes (134 MiB of BES Support's 145 MiB).

### Inside an `.fxf`

An `.fxf` is a MIME `multipart/digest` that stands for one source directory.

```text
Subject: BES Support                          <- the directory name
X-Relevant-When: ...                          <- digest.xml <Relevance>, repeatable
X-Relevance-Evaluation-Period: 0:15:0         <- H:M:S
X-Relevance-Child-Evaluation-Period: 0:15:0
Content-Type: multipart/digest; boundary="D29D"
```

Each member is wrapped in `message/rfc822` and is either another
`multipart/digest` (a sub-directory, nested up to four deep in BES Support) or a
`multipart/related` content item — one `.bes` file:

```text
Subject: Enable BigFix Client Interacting with Desktop
X-Relevant-When: name of operating system as lowercase starts with "win"
X-Relevant-When: exists file "sc.exe" of system folder     <- one per <Relevance>
X-Fixlet-ID: 540
X-Fixlet-Type: Task
X-Fixlet-Category: BES Client Setting
X-Fixlet-Default-Action: Action1
SuccessCriteria: <?xml ...?> <ActionSuccessCriteria ContentID="Action1">...
Content-Type: multipart/related; boundary="F540"
```

whose parts are the rendered description and the action scripts:

| Part | Becomes |
| --- | --- |
| `text/html` | `<Description>`, plus each action's `<PreLink>`/`<Link>`/`<PostLink>` |
| `application/x-Fixlet-Windows-Shell` with `Content-id: ActionN` | `<Action ID="ActionN">` |
| `application/x-bigfix-analysis-template` | the analysis's `<Property>` list |

The analysis template nests one more level the same way the directory listing
does — its own `Content-Type` sits in its body, not its headers.

## What `export` writes

```none
out/
├── Fixlets/
│   └── BES Support/                 <- "BES Support.fxf"
│       ├── digest.xml               <- the .fxf's own headers
│       ├── 540- Enable BigFix Client Interacting with Desktop.bes
│       └── Encryption/              <- a nested multipart/digest
│           ├── digest.xml
│           └── 1234- Something.bes
├── NonClientFiles/
├── OtherFiles/
├── site.xml
└── siteConfig.xml
```

Filenames follow the propagation convention `<id>- <title>.bes`, where the id is
`X-Fixlet-ID`. Characters Windows forbids are replaced with `_`, and each
component is capped at 150 characters so a deep tree still clears the 260-byte
path limit described in `RepositorySiteExample/README.md`. Files are written
UTF-8 with CRLF, matching the repository convention.

Evaluation periods are `H:M:S` in an `.fxf` and ISO-8601 in `digest.xml`, and
`digest.xsd` allows only a fixed set of durations. A value outside that set is
snapped **down** to the nearest legal one and warned about; `--exact-periods`
writes the real duration instead, at the cost of a `digest.xml` that will not
validate.

```console
$ python site_download.py export http://sync.bigfix.com/cgi-bin/bfgather/bigfixinventory -o out/
site version 22, 50 files
downloading 36 NonClientFiles (1.8 MiB)
version 22 -> C:\...\out
  133 files: 81 .bes, 14 digest.xml, 0 OtherFiles, 36 NonClientFiles
```

`--dry-run` reports the plan, including the download size, without fetching a
single body:

```console
$ python site_download.py export http://sync.bigfix.com/cgi-bin/bfgather/bessupport -o out/ --dry-run
site version 1522, 798 files
would download version 1522 of http://sync.bigfix.com/cgi-bin/bfgather/bessupport
  128 client files (11.4 MiB) via http://sync.bigfix.com/bfsites/bessupport_1522/__fullsite
  23 .fxf bundles -> Fixlets/
  105 other client files -> OtherFiles/
  670 NonClientFiles (133.8 MiB), one request each
  -> C:\...\out
```

### site.xml

A gathered site carries relevance on each digest, never on the site, so there
is nothing to recover `site.xml` from directly and it is written empty with a
comment saying so. `--hoist-site-relevance` applies a heuristic: if **every**
top-level digest carries one identical relevance clause, that clause was almost
certainly site-level before propagation, so it is moved into `site.xml` and
dropped from each `digest.xml`. It is off by default because it rewrites
relevance; check the result before trusting it.

## `diff`

Compares the two sides as unpacked source trees, so a change is reported
against the `.bes` file it lands in rather than against a 300 KB `.fxf`.

- Fixlets, `digest.xml`, `site.xml`, `siteConfig.xml` and OtherFiles are
  compared by the exact bytes of the rendered output, from `__fullsite`.
- NonClientFiles are compared by the SHA-256 the listing publishes, so they cost
  nothing to compare. `--deep` downloads and hashes them instead.

With one URL and no versions, it compares the current version against the one
before it:

```console
$ python site_download.py diff http://sync.bigfix.com/cgi-bin/bfgather/bessupport
comparing version 1521 against 1522
A: bessupport version 1521
B: bessupport version 1522

                   New  Modified  Deleted
-----------------------------------------
Fixlet               0        15        0
digest.xml           0         0        0
site.xml             0         0        0
OtherFile            0         0        0
NonClientFile        3         4        3

== Fixlet ==
  Modified  Fixlets/BES Support/6120- Update BES Root Server and Console Reference CA Bundles from BES Support.bes
  ...
== NonClientFile ==
  New       NonClientFiles/09-license-overview-main.57ed1790.js
  Deleted   NonClientFiles/09-license-overview-main.ee105fc0.js
  ...
```

That run is 4.9 MiB of traffic and about three seconds against a site whose full
content is 145 MiB.

Two sites, or two explicit versions:

```sh
python site_download.py diff <patch_QA_url> <patch_Production_url>
python site_download.py diff <url> --version 1519 --version2 1522
python site_download.py diff <url_a> <url_b> --version 4 --version2 9
```

One URL with only one version is refused rather than guessed at — pass both
versions or neither.

## Options

| Option | Meaning |
| --- | --- |
| `--version` / `--version2` | site version per side; default is the current one |
| `-o`, `--output` | export target directory |
| `--force` | export into a directory that already has files in it |
| `--no-nonclientfiles` | skip NonClientFiles on export — usually most of the bytes |
| `--dry-run` | report the export plan and download size, fetch nothing |
| `--deep` | diff NonClientFiles by downloading them, not by published hash |
| `--hoist-site-relevance` | move a universally shared digest clause into `site.xml` |
| `--exact-periods` | write real durations instead of ones `digest.xsd` accepts |
| `--workers` | parallel downloads (default 12) |
| `--timeout`, `--retries` | per request; retries back off 1s, 2s, 4s on timeouts and 429/5xx |
| `--verify` / `BES_SSL_VERIFY` | `true` (default), `false`, or a CA bundle path |
| `--quiet` | no progress on stderr |

The listing format is pinned by doctests:

```sh
python -m doctest site_download.py
```

## Limits and caveats

- **An `.fxf` is a compiled artifact, so this is a reconstruction, not the
  original source.** It round-trips through propagation, but it will not be
  byte-identical to the `.bes` files the content author wrote.
- **Verified against BES Support 1522**: all 1352 reconstructed `.bes` files and
  all 70 `digest.xml` files validate against `BES.xsd` and `digest.xsd`, and the
  action and analysis-property counts match the source bundles exactly. BES
  Support contains Fixlets, Tasks and Analyses. **Baselines and computer groups
  are untested** — no site checked carries one, and a content item whose
  `X-Fixlet-Type` is unrecognised is written as a `<Fixlet>` with a warning.
- **Description splitting is best-effort.** The propagation tool renders
  `<Description>` and the per-action link text into one HTML blob with comment
  markers. Groups anchored on `cid:ActionN` go back to that action. Groups
  anchored on an ordinary URL — 541 of them in BES Support — have no action
  behind them, so they are appended to the end of `<Description>`; the content
  survives, the original position may not.
- **Headers with no schema element round-trip as `<MIMEField>`**, which is how
  the propagation tool turns them back into headers. That covers
  `x-fixlet-domain_attributes`, `x-fixlet-modification-time`,
  `x-portal-fixlet-type` and the rest. `<Domain>` is not emitted:
  `X-Fixlet-Domain_Attributes` is a phrase like `BES Deploy Client`, and the
  schema wants exactly four characters, so inferring one would be a guess.
- **Multiple `X-Relevant-When` headers on a digest** are joined with `AND`,
  because `digest.xml` allows only one `<Relevance>`. On a content item they
  stay separate, one `<Relevance>` each.
- **Everything is read over whatever scheme the gather URL uses**, which for
  `sync.bigfix.com` is plain HTTP. The listing's signature is **not verified** —
  the tool strips the S/MIME wrapper and reads the payload. Treat a downloaded
  site as untrusted input.
- **`--version` depends on the host keeping old versions.** `sync.bigfix.com`
  keeps several; a mirror or an internal host may keep only the current one, in
  which case the tool reports the 404 and the current version number.
- The `uint32` after the `##SC001` magic is unidentified. It is not the
  inflated length and not a CRC32 of either form.

# `site_gather_trigger.py` — list gather URLs, trigger a gather

Talks to a BigFix root server over the REST API to answer two questions:

- **What is a site's gather URL?** — read from `/api/sites`.
- **Gather this site now** — `POST /data/trigger-gather-db-with-site`.

The gather URL is the identifier the root uses for a site everywhere else,
including the binary client site listing documented in
[parse_sites.md](parse_sites.md). Getting it from `/api/sites` is far easier
than pulling it out of a packet capture.

## Authentication

Verified against a live root server (BESAPI 4.4.9), not taken from
documentation:

1. `GET /api/login` with HTTP Basic auth returns **200 with an empty body**.
   The token arrives in a **`SessionToken` response header**, alongside
   `SessionTokenMaxAge` — 300 seconds on the server tested.
2. Every later request must send that value back in a **`SessionToken` request
   header**.

Two things that look like they should work but do not: the `SessionToken`
cookie the login response also sets is rejected on its own (401), and so is
`X-BES-SessionToken` (401). The header name has to be exactly `SessionToken`.

Because the token expires after five minutes, the script re-runs the login once
automatically when a request comes back 401 — but only if it holds credentials.
A token supplied with `--token` cannot be refreshed, so prefer
`--username` / `--password` for anything that might run long.

## Configuration

Command-line options win over environment variables. The variable names match
those used by `mcp/bigfix-root-mcp`, so an existing shell works unchanged.

| Option | Environment | Meaning |
| --- | --- | --- |
| `--server` | `BES_ROOT_SERVER` | Base URL, e.g. `https://besroot.example.com:52311`. Required. |
| `--username` | `BES_USER_NAME` | Operator name. |
| `--password` | `BES_PASSWORD` | Prompted for if a username is given without one. |
| `--token` | `BES_API_TOKEN` | An existing `SessionToken`; skips `/api/login`. |
| `--verify` | `BES_SSL_VERIFY` | `true` (default), `false`, or a path to a CA bundle. |

Prefer the environment variables over the command line for the password and
token: command-line arguments are visible to other processes on the machine.
`--verify false` prints a warning to stderr; use it only against lab servers.

### Other options

| Option | Meaning |
| --- | --- |
| `--list-sites` | Print the gather URL of every external site, one per line |
| `--all-site-types` | Widen `--list-sites` to custom, operator and action sites |
| `--names` | Prefix each listed URL with its site kind and name |
| `--update GATHER_URL` | Ask the root to gather that site now |
| `--dry-run` | With `--update`, show the request and payload without sending |
| `--timeout` | Per-request timeout in seconds (default 30) |
| `--retries` | Attempts per request on timeouts and 429/5xx (default 3) |

Retries back off exponentially (1s, 2s, 4s…). Other 4xx responses fail
immediately rather than being retried.

## Usage

List external site gather URLs:

```console
$ export BES_ROOT_SERVER=https://besroot.example.com:52311
$ export BES_USER_NAME=myoperator BES_PASSWORD=...
$ python site_gather_trigger.py --list-sites
http://sync.bigfix.com/cgi-bin/bfgather/bessupport
http://sync.bigfix.com/cgi-bin/bfgather/bessecurity
...
39 sites
```console

The count goes to stderr, so `--list-sites > urls.txt` yields a clean file.
`--names` adds context when you are looking for one site by name:

```console
$ python site_gather_trigger.py --list-sites --names
ExternalSite   BES Support      http://sync.bigfix.com/cgi-bin/bfgather/bessupport
```

Check what a gather request would send, without contacting the server at all
(`--dry-run` on its own needs no credentials):

```console
$ python site_gather_trigger.py --server https://besroot.example.com:52311 \
    --update http://sync.bigfix.com/cgi-bin/bfgather/bessupport --dry-run
POST https://besroot.example.com:52311/data/trigger-gather-db-with-site
Content-Type: application/octet-stream
Content-Length: 54
payload: 32 00 00 00 + 'http://sync.bigfix.com/cgi-bin/bfgather/bessupport'
```console

Then send it:

```

$ python site_gather_trigger.py --update <http://sync.bigfix.com/cgi-bin/bfgather/bessupport>
gather requested for <http://sync.bigfix.com/cgi-bin/bfgather/bessupport> -> HTTP 200

```

## The request payload

`POST /data/trigger-gather-db-with-site` takes `Content-Type:
application/octet-stream`, and the body is a single length-prefixed string in
the same encoding the client site listing uses: a **little-endian `uint32` byte
count followed by the raw ASCII URL**. A 50-character URL is therefore preceded
by `32 00 00 00` (0x32 = 50). See
[parse_sites.md](parse_sites.md#primitives) for where that convention comes
from.

`encode_gather_url()` carries a doctest pinning that prefix:

```sh
python -m doctest site_gather_trigger.py
```

Non-ASCII URLs are rejected rather than silently encoded some other way.

## Notes and limits

- **Not idempotent in the usual sense.** Each `--update` queues a gather; it is
  safe to repeat, but it does real work on the root. Use `--dry-run` first.
- **`/api/sites` returns a `GatherURL` for all site types**, not only external
  ones — custom, operator and action sites have them too. `--list-sites`
  filters to `ExternalSite` unless you pass `--all-site-types`.
- **Everything except the trigger POST has been exercised against a live
  root.** The payload format and headers for `--update` are confirmed, but the
  endpoint's response body and status have not been observed, so the script
  simply reports whatever comes back.
- Results are limited to what the configured operator can see. A non-master
  operator's site list is a subset, not the deployment's full list.
- The script is read-only apart from `--update`; it never writes site content.

# Alternatives

See `site_gather_trigger.sh` for an example of using curl to trigger a site gather.  This performs a login with HTTP BASIC authentication, obtains a session token, and uses that token to POST the gather.

An alternative to trigger a gather request for *all* sites, which does not require credentials:

```
curl -k https://bes-root.local:52311/cgi-bin/bfenterprise/BESGatherMirrorNew.exe/-triggergatherdb?trigger
```

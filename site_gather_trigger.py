#!/usr/bin/env python3
"""
List BigFix site gather URLs, and ask the root server to gather one now.

    python site_gather_trigger.py --list-sites
    python site_gather_trigger.py --update http://sync.bigfix.com/cgi-bin/bfgather/bessupport

Authentication
--------------
`GET /api/login` with HTTP Basic auth returns the session token in a
`SessionToken` *response header* (body is empty), together with
`SessionTokenMaxAge` -- 300 seconds on the root this was developed against.
Every later request must carry that value back in a `SessionToken` *request
header*; the `SessionToken` cookie the login also sets is not accepted on its
own, and neither is `X-BES-SessionToken`. A token that expires mid-run is
refreshed once automatically, so pass credentials rather than `--token` for
anything long-running.

Configuration, command line taking precedence over environment:

    --server    / BES_ROOT_SERVER   https://besroot.example.com:52311
    --username  / BES_USER_NAME
    --password  / BES_PASSWORD      prompted for if a username is given without one
    --token     / BES_API_TOKEN     an existing SessionToken; skips /api/login
    --verify    / BES_SSL_VERIFY    true | false | /path/to/ca-bundle.pem

The gather trigger payload is the same length-prefixed string the client site
listing uses: a little-endian uint32 byte count followed by the raw URL bytes,
so a 50-character URL is preceded by 32 00 00 00. See README.md.
"""
from __future__ import annotations

import argparse
import getpass
import os
import struct
import sys
import time
import xml.etree.ElementTree as ET

import requests

LOGIN_PATH = "/api/login"
SITES_PATH = "/api/sites"
TRIGGER_PATH = "/data/trigger-gather-db-with-site"

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
SITE_TAGS = ("ExternalSite", "CustomSite", "OperatorSite", "ActionSite")


class GatherError(RuntimeError):
    """Anything that should stop the run with a readable message."""


def encode_gather_url(url: str) -> bytes:
    """uint32 little-endian byte count, then the URL bytes.

    >>> encode_gather_url("http://sync.bigfix.com/cgi-bin/bfgather/bessupport")[:4].hex()
    '32000000'
    """
    try:
        raw = url.encode("ascii")
    except UnicodeEncodeError as exc:
        raise GatherError("Gather URL must be ASCII: %s" % exc) from exc
    if not raw:
        raise GatherError("Gather URL is empty")
    return struct.pack("<I", len(raw)) + raw


class RootServer:
    """Minimal authenticated client for one BigFix root server."""

    def __init__(self, server, verify=True, timeout=30, retries=3):
        self.base = server.rstrip("/")
        self.verify = verify
        self.timeout = timeout
        self.retries = max(1, retries)
        self.session = requests.Session()
        self.token = None
        self._auth = None          # (username, password), kept only for re-login

    # -- auth ------------------------------------------------------------
    def login(self, username, password):
        self._auth = (username, password)
        self._refresh_token()

    def use_token(self, token):
        self.token = token
        self._auth = None

    def _refresh_token(self):
        if not self._auth:
            raise GatherError(
                "Session token rejected and no credentials available to log in "
                "again. Tokens expire (SessionTokenMaxAge, 300s by default); "
                "pass --username/--password instead of --token."
            )
        resp = self._send("GET", LOGIN_PATH, auth=self._auth, _authenticated=False)
        if resp.status_code == 401:
            raise GatherError(
                "%s rejected the credentials for user %r (HTTP 401)"
                % (LOGIN_PATH, self._auth[0])
            )
        token = resp.headers.get("SessionToken")
        if not token:
            raise GatherError(
                "%s returned %d without a SessionToken header"
                % (LOGIN_PATH, resp.status_code)
            )
        self.token = token

    # -- transport -------------------------------------------------------
    def _send(self, method, path, _authenticated=True, **kwargs):
        """One request, with backoff on transient failures. No 401 handling."""
        url = self.base + path
        headers = dict(kwargs.pop("headers", {}) or {})
        if _authenticated:
            headers["SessionToken"] = self.token
        last = None
        for attempt in range(self.retries):
            try:
                resp = self.session.request(
                    method, url, headers=headers, verify=self.verify,
                    timeout=self.timeout, **kwargs
                )
            except requests.RequestException as exc:
                last = exc
            else:
                if resp.status_code not in RETRY_STATUS:
                    if resp.status_code >= 400 and resp.status_code != 401:
                        raise GatherError(
                            "%s %s -> HTTP %d: %s"
                            % (method, path, resp.status_code, resp.text.strip()[:300])
                        )
                    return resp
                last = GatherError(
                    "%s %s -> HTTP %d" % (method, path, resp.status_code)
                )
            if attempt + 1 < self.retries:
                time.sleep(2 ** attempt)
        raise GatherError("%s %s failed after %d attempts: %s"
                          % (method, path, self.retries, last))

    def request(self, method, path, **kwargs):
        """Authenticated request; re-logs in once if the token has expired."""
        resp = self._send(method, path, **kwargs)
        if resp.status_code == 401:
            self._refresh_token()
            resp = self._send(method, path, **kwargs)
            if resp.status_code == 401:
                raise GatherError(
                    "%s %s -> HTTP 401 after re-authenticating; check that the "
                    "operator has rights to this endpoint" % (method, path)
                )
        return resp

    # -- operations ------------------------------------------------------
    def gather_urls(self, tags=("ExternalSite",)):
        """GatherURL of every site of the requested kinds, in server order."""
        body = self.request("GET", SITES_PATH).content
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise GatherError("%s returned unparseable XML: %s" % (SITES_PATH, exc)) from exc
        out = []
        for site in root:
            if site.tag not in tags:
                continue
            url = site.findtext("GatherURL")
            if url:
                out.append((site.tag, site.findtext("Name") or "", url.strip()))
        return out

    def trigger_gather(self, gather_url):
        payload = encode_gather_url(gather_url)
        return self.request(
            "POST", TRIGGER_PATH, data=payload,
            headers={"Content-Type": "application/octet-stream"},
        )


def parse_verify(raw):
    if raw is None or raw == "":
        return True
    low = raw.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return raw  # a CA bundle path


def build_parser():
    p = argparse.ArgumentParser(
        description="List BigFix gather URLs or trigger a gather for one site.",
        epilog="Credentials may also come from BES_ROOT_SERVER, BES_USER_NAME, "
               "BES_PASSWORD, BES_API_TOKEN and BES_SSL_VERIFY.",
    )
    p.add_argument("--server", default=os.environ.get("BES_ROOT_SERVER"),
                   help="Root server base URL, e.g. https://host:52311")
    p.add_argument("--username", default=os.environ.get("BES_USER_NAME"))
    p.add_argument("--password", default=os.environ.get("BES_PASSWORD"),
                   help="Prompted for if omitted. Prefer the environment "
                        "variable over the command line, which is visible to "
                        "other processes.")
    p.add_argument("--token", default=os.environ.get("BES_API_TOKEN"),
                   help="An existing SessionToken; skips /api/login. Expires "
                        "after SessionTokenMaxAge and cannot be refreshed.")
    p.add_argument("--verify", default=os.environ.get("BES_SSL_VERIFY"),
                   help="true (default), false, or a path to a CA bundle")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--retries", type=int, default=3,
                   help="Attempts per request on timeouts and 429/5xx (default 3)")

    p.add_argument("--list-sites", action="store_true",
                   help="Print the gather URL of every external site")
    p.add_argument("--all-site-types", action="store_true",
                   help="With --list-sites, include custom, operator and action sites")
    p.add_argument("--names", action="store_true",
                   help="With --list-sites, prefix each URL with its site kind and name")
    p.add_argument("--update", metavar="GATHER_URL",
                   help="Ask the root server to gather this site now")
    p.add_argument("--dry-run", action="store_true",
                   help="With --update, show the request and payload without sending it")
    return p


def resolve_auth(args):
    """Return (token, username, password); exactly one auth path is used."""
    if args.token:
        return args.token, None, None
    if not args.username:
        raise GatherError(
            "No credentials. Pass --token/BES_API_TOKEN, or "
            "--username/BES_USER_NAME with --password/BES_PASSWORD."
        )
    password = args.password
    if not password:
        if not sys.stdin.isatty():
            raise GatherError(
                "No password supplied and no TTY to prompt on; set BES_PASSWORD."
            )
        password = getpass.getpass("Password for %s: " % args.username)
    return None, args.username, password


def main(argv=None):
    args = build_parser().parse_args(argv)

    if not (args.list_sites or args.update):
        build_parser().error("nothing to do: pass --list-sites and/or --update URL")
    if not args.server:
        build_parser().error("--server (or BES_ROOT_SERVER) is required")

    verify = parse_verify(args.verify)
    if verify is False:
        import urllib3  # noqa: PLC0415 - only needed when TLS checks are off
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print("warning: TLS certificate verification is disabled", file=sys.stderr)

    # --dry-run never contacts the server, so it never needs credentials.
    if args.update and args.dry_run and not args.list_sites:
        payload = encode_gather_url(args.update)
        print("POST %s%s" % (args.server.rstrip("/"), TRIGGER_PATH))
        print("Content-Type: application/octet-stream")
        print("Content-Length: %d" % len(payload))
        print("payload: %s" % payload[:4].hex(" "), "+", repr(args.update))
        return 0

    token, username, password = resolve_auth(args)
    rs = RootServer(args.server, verify=verify, timeout=args.timeout,
                    retries=args.retries)
    if token:
        rs.use_token(token)
    else:
        rs.login(username, password)

    if args.list_sites:
        tags = SITE_TAGS if args.all_site_types else ("ExternalSite",)
        rows = rs.gather_urls(tags)
        for kind, name, url in rows:
            print("%-14s %-45s %s" % (kind, name, url) if args.names else url)
        print("%d sites" % len(rows), file=sys.stderr)

    if args.update:
        payload = encode_gather_url(args.update)
        if args.dry_run:
            print("dry run: would POST %d bytes (%s + URL) to %s"
                  % (len(payload), payload[:4].hex(" "), TRIGGER_PATH),
                  file=sys.stderr)
            return 0
        resp = rs.trigger_gather(args.update)
        print("gather requested for %s -> HTTP %d %s"
              % (args.update, resp.status_code, resp.text.strip()[:200]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GatherError as err:
        print("error: %s" % err, file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)

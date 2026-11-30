# bigfix_site_decode

Two small tools for working with BigFix **sites** — what a root server offers,
what a client is told about them, and how to make the root gather one.

| Script | What it does | Details |
| --- | --- | --- |
| `parse_site_listing.py` | Decodes the binary site-listing response a relay or root returns to a client, and extracts the S/MIME mastheads and subscribe/unsubscribe actions embedded in it. Works offline, from a captured response. | [parse_sites.md](parse_sites.md) |
| `site_gather_trigger.py` | Logs in to a root server's REST API to list site gather URLs, and can ask the root to gather a given site immediately. | [GatherSite.md](GatherSite.md) |

The two overlap on one point. A site's **gather URL** is the identifier the root
uses for it everywhere, and both tools surface it: the parser recovers it from a
capture, while `site_gather_trigger.py --list-sites` just reads it from
`/api/sites`. The REST route is the practical one day to day. Reach for the
parser when you need what the API does not expose — a site's subscription mode,
the relevance behind a subscription filter, or the signed action documents
themselves.

```sh
# what sites does the root offer, and where does each come from?
python site_gather_trigger.py --list-sites

# gather one of them now
python site_gather_trigger.py --update http://sync.bigfix.com/cgi-bin/bfgather/bessupport

# what did the root actually send a client?
python parse_site_listing.py site_listing.bin --dump out/
```

`site_listing.bin` is a captured response kept here as the parser's test case
and as the reference for the format write-up. It is from an internal dev root
and names internal hosts and an operator account, so keep it out of anything
externally visible.

Both scripts are plain Python 3 and need only `requests`
(`site_gather_trigger.py`); the parser uses the standard library alone.

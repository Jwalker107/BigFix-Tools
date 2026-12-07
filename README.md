# BigFix-Tools

Small tools for working with BigFix **sites** — what a root server offers, what
a client is told about them, how to make the root gather one, and what is
actually inside one.

| Script | What it does | Details |
| --- | --- | --- |
| `parse_site_listing.py` | Decodes the binary site-listing response a relay or root returns to a client, and extracts the S/MIME mastheads and subscribe/unsubscribe actions embedded in it. Works offline, from a captured response. | [parse_sites.md](site_listing/parse_sites.md) |
| `site_gather_trigger.py` | Logs in to a root server's REST API to list site gather URLs, and can ask the root to gather a given site immediately. | [site_gather_trigger.md](site_gather/site_gather_trigger.md) |
| `site_download.py` | Gathers an external content site itself, straight from its gather URL, and unpacks the `.fxf` bundles back into the `Fixlets/` + `digest.xml` source layout that BFPropTool and the Repository Site gather consume. Also diffs two sites, or two versions of one site. | [site_download.md](site_download/site_download.md) |

They overlap on one point. A site's **gather URL** is the identifier the root
uses for it everywhere, and all three take it: the parser recovers it from a
capture, `site_gather_trigger.py --list-sites` reads it from `/api/sites`, and
`site_download.py` fetches the site itself from it. The REST route is the
practical way to find one day to day. Reach for the parser when you need what
the API does not expose — a site's subscription mode, the relevance behind a
subscription filter, or the signed action documents themselves.

```sh
# what sites does the root offer, and where does each come from?
python site_gather_trigger.py --list-sites

# gather one of them now
python site_gather_trigger.py --update http://sync.bigfix.com/cgi-bin/bfgather/bessupport

# what did the root actually send a client?
python parse_site_listing.py site_listing.bin --dump out/

# what is in the site, as source? and what changed in the last version?
python site_download.py export http://sync.bigfix.com/cgi-bin/bfgather/bessupport -o out/
python site_download.py diff http://sync.bigfix.com/cgi-bin/bfgather/bessupport
```

`site_listing.bin` is a captured response kept here as the parser's test case
and as the reference for the format write-up. It is from an internal dev root
and names internal hosts and an operator account, so keep it out of anything
externally visible.

All three are plain Python 3. `site_gather_trigger.py` and `site_download.py`
need `requests`; `parse_site_listing.py` uses the standard library alone.

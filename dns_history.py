"""Add past IP addresses from mnemonic's public passive DNS to dns_feed.csv.
python dns_history.py               all websites in your complaints
python dns_history.py google.com    only the names you type
Note: each name you look up is sent to mnemonic. Get approval before using real complaint data."""
import csv, datetime as dt, json, sqlite3, sys, time
from pathlib import Path
import requests

API = "https://api.mnemonic.no/pdns/v3/"
FEED = Path("dns_feed.csv")


def saved_domains():
    if not Path("data/patrol.db").exists():
        return []
    con = sqlite3.connect("data/patrol.db")
    rows = con.execute("select info from ind where type in('url','domain')").fetchall()
    con.close()
    return sorted({d for info, in rows if (d := json.loads(info).get("domain"))})


def history(domain):
    """[(ip, first seen date)] for one name."""
    r = requests.get(API + domain, params={"limit": 100}, timeout=20)
    r.raise_for_status()
    out = []
    for x in r.json().get("data") or []:
        if x.get("rrtype", "").lower() in ("a", "aaaa") and x.get("query", "").rstrip(".") == domain:
            day = dt.datetime.fromtimestamp(x["firstSeenTimestamp"] / 1000, dt.timezone.utc).date()
            out.append((x["answer"], day.isoformat()))
    return out


def main(domains, wait=7):   # the free limit is 10 requests a minute
    have = set()
    if FEED.exists():
        with FEED.open(encoding="utf-8-sig", newline="") as f:
            have = {(r[0].lower(), r[1]) for r in csv.reader(f) if len(r) > 1}
    if not domains:
        print("No websites found. Upload a complaint file first, or type a domain name.")
    for n, d in enumerate(domains):
        if n:
            time.sleep(wait)
        try:
            found = history(d)
        except (requests.RequestException, ValueError) as e:
            print(f"{d}: lookup failed ({type(e).__name__}). Try again later.")
            continue
        new = [(d, ip, day, "mnemonic") for ip, day in found if (d, ip) not in have]
        with FEED.open("a", encoding="utf-8", newline="") as f:
            csv.writer(f).writerows(new)
        have |= {(d, row[1]) for row in new}
        print(f"{d}: {len(found)} records, {len(new)} new")


if __name__ == "__main__":
    main([a.lower() for a in sys.argv[1:]] or saved_domains())
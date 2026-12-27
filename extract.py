"""Requirement (b): cyber indicator extraction.
Patterns and keyword context run first. The local Ollama model then adds what
they miss; an AI value is kept only if it really appears in the text."""
import json
import re
import urllib.request

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL = "qwen2.5:1.5b"

TLDS = ("com|in|net|org|info|biz|co|io|me|xyz|top|online|site|shop|store|live|club|vip|"
        "app|link|work|icu|cc|tk|ml|ga|cf|gq|pw|buzz|fun|space|website|tech|pro|ru|cn|uk|us")
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
UPI = re.compile(r"(?<![\w.+-])[\w.-]{2,}@[a-z]{2,}(?![\w-]|\.\w)", re.I)
URL = re.compile(r"(?:https?://|upi://|www\.)[^\s<>\"',;|]+|"
                 r"(?<![\w@./-])(?:[a-z0-9-]+\.)+(?:" + TLDS + r")(?![\w-]|\.\w)(?:/[^\s<>\"',;|]*)?", re.I)
PHONE = r"(?<![\w+])(?:(?:\+?91|0)[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\w)"
WA_WORD = r"(?:whats\s?app|\bwa\b)"
LABEL = r"\s*(?:(?:number|num|no|id)\b\.?)?\s*(?:is|:|-|=|on|at)?\s*"
WA_NUM = [re.compile(WA_WORD + LABEL + "(" + PHONE + ")", re.I),
          re.compile("(" + PHONE + r")\s*\(?\s*(?:on\s+)?" + WA_WORD, re.I)]
HANDLE = r"\s*(?:(?:id|handle|username|user|account|page|channel|group)\b\s*)*(?:is\b|:|-|=)?\s*@"
INSTA_AT = re.compile(r"\b(?:instagram|insta|ig)\b" + HANDLE + r"([\w.]{3,30})", re.I)
TG_AT = re.compile(r"\b(?:telegram|tg)\b" + HANDLE + r"(\w{4,32})", re.I)
IFSC = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
ACCOUNT = re.compile(r"(?:\ba/c|\bacc(?:oun)?t\b|\bacct\b)" + LABEL + r"(\d{9,18})(?!\d)", re.I)
TXN = re.compile(r"(?:\butr\b|\btxn\b|transaction|\brrn\b)" + LABEL + r"([A-Z0-9]*\d{9,}[A-Z0-9]*)", re.I)
IP = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w]|\.\d)")
CRYPTO = re.compile(r"\b(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,59}|T[1-9A-HJ-NP-Za-km-z]{33})\b")
APK = re.compile(r"(?<![\w./-])[\w-]+\.apk\b", re.I)
PAY_HOSTS = ("razorpay.me", "rzp.io", "paytm.me", "phon.pe", "cfre.in", "instamojo.com",
             "imojo.in", "paypal.me", "buymeacoffee.com")
SKIP_PATHS = {"", "p", "reel", "reels", "stories", "explore", "watch", "share", "sharer",
              "login", "events", "marketplace"}


def clean(text):
    """Undo common disguises: hxxp, [.], (dot), [at]."""
    text = re.sub(r"\bhxxp", "http", text, flags=re.I)
    text = re.sub(r"\s*[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]\s*", ".", text, flags=re.I)
    return re.sub(r"\s*[\[\(\{]\s*(?:@|at)\s*[\]\)\}]\s*", "@", text, flags=re.I)


def norm_phone(raw):
    return "+91" + re.sub(r"\D", "", raw)[-10:]


def classify_url(url):
    """Return a list of (type, value) for one URL."""
    url = url.rstrip(".,;:!?)]}'\"")
    if url.lower().startswith("upi://"):
        found = [("payment_link", url)]
        m = re.search(r"[?&]pa=([^&]+)", url)
        return found + ([("upi_id", m.group(1).replace("%40", "@").lower())] if m else [])
    rest = re.sub(r"^https?://", "", url, flags=re.I)
    host, _, path = rest.partition("/")
    host = re.sub(r"^(?:www|m|web)\.", "", host.lower().split("?")[0].split(":")[0])
    parts = [p for p in path.split("?")[0].split("/") if p]
    first = parts[0] if parts else ""
    full = "https://" + host + ("/" + path if path else "")

    if host in ("instagram.com", "instagr.am"):
        if first.lower() in SKIP_PATHS:
            return [("url", full)]
        return [("instagram_profile", "https://instagram.com/" + first.lower()),
                ("instagram_handle", "@" + first.lower())]
    if host in ("facebook.com", "fb.com", "fb.me"):
        if first == "profile.php":
            m = re.search(r"id=(\d+)", path)
            return [("facebook_profile", "https://facebook.com/profile.php?id=" + m.group(1))] if m else []
        if first.lower() in ("pages", "groups") and len(parts) > 1:
            kind = "facebook_page" if first.lower() == "pages" else "facebook_group"
            return [(kind, "https://facebook.com/" + "/".join(parts[:3]))]
        if first.lower() in SKIP_PATHS:
            return [("url", full)]
        return [("facebook_profile", "https://facebook.com/" + first.lower())]
    if host in ("t.me", "telegram.me", "telegram.dog"):
        if first == "s" and len(parts) > 1:
            first = parts[1]
        if first.startswith("+") or first == "joinchat":
            return [("telegram_group", "https://t.me/" + "/".join(parts))]
        return [("telegram_username", "@" + first.lower())] if first else []
    if host == "chat.whatsapp.com":
        return [("whatsapp_group", full)]
    if host in ("wa.me", "api.whatsapp.com"):
        m = re.search(r"(?:wa\.me/\+?|phone=(?:\+|%2B)?)(\d{10,15})", full)
        number = ("+" if m and len(m.group(1)) > 10 else "+91") + m.group(1) if m else ""
        return [("whatsapp_link", full)] + ([("whatsapp_number", number)] if m else [])
    if host == "youtu.be" or host.endswith(("youtube.com", "twitter.com")) or host == "x.com":
        return [("social_url", full)]
    if host in PAY_HOSTS:
        return [("payment_link", full)]
    found = [("domain", host)]
    if path or url.lower().startswith(("http", "www.")):
        found.append(("url", full))
    return found


def pattern_indicators(text):
    text = clean(text)
    found = []
    for u in URL.findall(text):
        found += classify_url(u)
    found += [("email", e.lower()) for e in EMAIL.findall(text)]
    found += [("upi_id", u.lower()) for u in UPI.findall(text)]
    found += [("instagram_handle", "@" + h.rstrip(".").lower()) for h in INSTA_AT.findall(text)]
    found += [("telegram_username", "@" + h.lower()) for h in TG_AT.findall(text)]
    channels = {c.lower() for c in re.findall(
        r"(?:t\.me/s/|telegram\s+channel\b[^.\n]{0,25}?(?:t\.me/|@)|\bchannel\s+(?:https?://)?t\.me/)(\w{4,32})", text, re.I)}
    found = [("telegram_channel", v) if t == "telegram_username" and v.lstrip("@") in channels else (t, v)
             for t, v in found]
    for pattern in WA_NUM:
        found += [("whatsapp_number", norm_phone(n)) for n in pattern.findall(text)]
    accounts = ACCOUNT.findall(text)
    txns = TXN.findall(text)
    found += [("bank_account", a) for a in accounts] + [("transaction_id", t) for t in txns]
    not_phones = {d[-10:] for d in accounts + txns}
    found += [("phone", norm_phone(p)) for p in re.findall(PHONE, text)
              if re.sub(r"\D", "", p)[-10:] not in not_phones]
    found += [("ifsc", c) for c in IFSC.findall(text)]
    found += [("ip_address", i) for i in IP.findall(text)]
    found += [("crypto_wallet", c) for c in CRYPTO.findall(text)]
    found += [("apk_file", a) for a in APK.findall(text)]
    return list(dict.fromkeys(found))


AI_TYPES = ("instagram_handle", "facebook_profile", "facebook_page", "telegram_username",
            "upi_id", "app_name", "suspect_name", "suspect_alias", "suspect_address")


def ask_ollama(prompt):
    body = json.dumps({"model": MODEL, "prompt": prompt, "stream": False,
                       "format": "json", "options": {"temperature": 0, "num_ctx": 2048}})
    req = urllib.request.Request(OLLAMA_URL, body.encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.load(r)["response"]


def plausible(kind, value):
    """Reject values whose shape does not fit the type the model gave them."""
    looks_technical = URL.search(value) or "@" in value or re.search(PHONE, value)
    if kind in ("suspect_name", "suspect_alias"):
        return bool(re.fullmatch(r"[^\W\d_](?:[^\d_/\\@:]*[^\W\d_.])?\.?", value)) and not URL.search(value)
    if kind == "suspect_address":
        return len(value.split()) > 1 and not looks_technical
    if kind == "upi_id":
        return bool(UPI.fullmatch(value))
    if kind in ("instagram_handle", "telegram_username"):
        return bool(re.fullmatch(r"@?[\w.]{3,32}", value)) and not re.fullmatch(r"[\d.]+", value)
    if kind in ("facebook_profile", "facebook_page"):
        return not re.fullmatch(r"[\d+ -]+", value)
    return True


def whole_match(value, text):
    """True if value appears on its own, not as a piece of a handle, link or email."""
    return re.search(r"(?<![\w@./-])" + re.escape(value) + r"(?![\w@/-]|\.\w)", text, re.I)


def ai_indicators(text, ask=ask_ollama):
    """Return (list of (type, value), error message)."""
    prompt = ("Find details of the SUSPECT (not the victim) in this complaint. Reply as JSON: "
              '{"items": [{"type": "", "value": ""}]}. Allowed types: ' + ", ".join(AI_TYPES) +
              ". Copy each value exactly from the text. Do not guess.\n\n" + text[:3000])
    try:
        items = json.loads(ask(prompt)).get("items", [])
        flat = " ".join(text.split())
        found = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            kind, value = item.get("type"), item.get("value")
            if kind not in AI_TYPES or not isinstance(value, str):
                continue
            value = " ".join(value.split())
            if len(value) > 2 and plausible(kind, value) and whole_match(value, flat):
                found.append((kind, value))
        return found, ""
    except (OSError, ValueError, AttributeError) as e:
        return [], f"{type(e).__name__}: {e}"


def extract(text, ask=ask_ollama, use_ai=True):
    found = [{"type": t, "value": v, "source": "pattern"} for t, v in pattern_indicators(text)]
    error = ""
    if use_ai and text.strip():
        extra, error = ai_indicators(clean(text), ask)
        for t, v in extra:
            short = v.lower().lstrip("@")
            # already covered, e.g. "demo.page" inside a Facebook link found by pattern
            if not any(short in f["value"].lower() for f in found):
                found.append({"type": t, "value": v, "source": "ai"})
    return {"indicators": found, "ai_error": error}


# ---- used by the website (app.py) ----
HANDLE_COLUMNS = (("insta", "instagram_handle"), ("telegram", "telegram_username"),
                  ("facebook", "facebook_profile"))


def fields(row):
    """Only the complaint text and suspect columns, never the victim's columns."""
    return {c: str(v).strip() for c, v in row.items()
            if str(v).strip() and re.search("additional|suspect", c, re.I)}


def find(cols, ask=ask_ollama, use_ai=True):
    """Return ({(type, value): {"field", "found_by"}}, ai_status)."""
    out, errors = {}, []
    for column, text in cols.items():
        name = column.lower()
        free = any(w in name for w in ("additional", "name", "address"))
        result = extract(text if "additional" in name else f"{column}: {text}", ask, use_ai and free)
        if result["ai_error"]:
            errors.append(result["ai_error"])
        items = result["indicators"]
        # a bare username in a suspect column: the header says what it is
        if not items and "suspect" in name and re.fullmatch(r"@?[A-Za-z_][\w.]{2,39}", text):
            kind = next((k for w, k in HANDLE_COLUMNS if w in name), "")
            if kind:
                items = [{"type": kind, "value": "@" + text.lstrip("@").lower(), "source": "pattern"}]
        for i in items:
            by = "local AI (verify)" if i["source"] == "ai" else "pattern"
            out.setdefault((i["type"], i["value"]), {"field": column, "found_by": by})
    # one row per website: drop the bare domain when its URL is also listed
    hosts = {v.split("//")[-1].split("/")[0].split("?")[0] for t, v in out if t == "url"}
    out = {k: m for k, m in out.items() if not (k[0] == "domain" and k[1] in hosts)}
    status = "off" if not use_ai else "unavailable: " + errors[0] if errors else "ok"
    return out, status
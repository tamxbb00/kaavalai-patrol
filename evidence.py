"""Encrypted evidence files, extra captures and infrastructure clusters."""
import hashlib, re
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken


def key(folder):
    """One key per data folder. Back it up: evidence cannot be opened without it."""
    p = Path(folder) / "evidence.key"
    if not p.exists():
        p.parent.mkdir(exist_ok=True)
        p.write_bytes(Fernet.generate_key())
    return Fernet(p.read_bytes())


def save(folder, data, suffix):
    """Store encrypted; the name is the SHA-256 of the original bytes."""
    h = hashlib.sha256(data).hexdigest()
    Path(folder).mkdir(exist_ok=True)
    (Path(folder) / (h + suffix)).write_bytes(key(folder).encrypt(data))
    return h


def load(path):
    """Original bytes, or None if the file was changed. Older unencrypted files still open."""
    path = Path(path)
    raw = path.read_bytes()
    if raw.startswith(b"gAAAA"):
        try:
            raw = key(path.parent).decrypt(raw)
        except InvalidToken:
            return None
    if not re.fullmatch("[0-9a-f]{64}", path.stem):   # not an evidence file, nothing to check
        return raw
    return raw if hashlib.sha256(raw).hexdigest() == path.stem else None


def qr_images(folder, data):
    """Cut each QR code out of a screenshot and keep it as its own evidence file."""
    try:
        import cv2, numpy as np
        img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
        ok, points = getattr(cv2, "QRCodeDetectorAruco", cv2.QRCodeDetector)().detectMulti(img)
        out = []
        for quad in points if ok else []:
            x, y, w, h = cv2.boundingRect(quad.astype(int))
            crop = img[max(y - 10, 0):y + h + 10, max(x - 10, 0):x + w + 10]
            out.append(save(folder, cv2.imencode(".png", crop)[1].tobytes(), ".png"))
        return out
    except Exception:
        return []


def image_text(data):
    """Words inside images. Needs the Tesseract program; returns '' without it."""
    try:
        import io, pytesseract
        from PIL import Image
        windows = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
        if windows.exists():
            pytesseract.pytesseract.tesseract_cmd = str(windows)
        return pytesseract.image_to_string(Image.open(io.BytesIO(data)), timeout=30)[:5000]
    except Exception:
        return ""


def clusters(sites):
    """sites: {domain: info}. Returns [(domains, shared clues)] for connected websites."""
    owners = {}
    for d, f in sites.items():
        n = f.get("network", {})
        shared_host = n.get("cdn", "not detected") != "not detected"   # CDN addresses prove nothing
        clues = []
        if not shared_host:
            clues += [("IP", f.get("ip"))] + [("nameserver", x.lower()) for x in n.get("NS", [])]
        if isinstance(f.get("ssl"), dict):
            clues.append(("SSL certificate", f["ssl"].get("sha256")))
        clues.append(("registrant", f.get("registrant")))
        clues += [("payment ID", x) for x in f.get("payment_ids", []) + f.get("repeated_payment", [])]
        for other in f.get("related", []):
            clues.append(("page link or redirect", "|".join(sorted((d, other)))))
            owners.setdefault(("page link or redirect", "|".join(sorted((d, other)))), set()).add(other)
        for c in clues:
            if c[1]:
                owners.setdefault(c, set()).add(d)
    group = {d: {d} for d in sites}
    for members in owners.values():
        merged = set().union(*(group.setdefault(d, {d}) for d in members))
        for d in merged:
            group[d] = merged
    out = []
    for members in {id(g): g for g in group.values()}.values():
        if len(members) > 1:
            why = sorted(f"{k}: {v.replace('|', ' and ')[:60]}" for (k, v), m in owners.items()
                         if len(m & members) > 1)
            out.append((sorted(members), why))
    return sorted(out)
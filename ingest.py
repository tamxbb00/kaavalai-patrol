"""Requirement (a): read a daily NCRP export (XLSX/CSV) and analyse the
Crime Additional Information field and the suspect detail fields.
Usage: python ingest.py complaints.xlsx [--no-ai]"""
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import extract as x


def key(header):
    return re.sub(r"[^a-z]", "", str(header or "").lower())


def read_rows(path):
    """Return (headers, rows). Title rows above the header are skipped."""
    path = Path(path)
    if path.suffix.lower() == ".csv":
        try:
            with open(path, encoding="utf-8-sig", newline="") as f:
                table = list(csv.reader(f))
        except UnicodeDecodeError:
            with open(path, encoding="cp1252", newline="") as f:
                table = list(csv.reader(f))
    elif path.suffix.lower() == ".xlsx":
        from openpyxl import load_workbook
        book = load_workbook(path, read_only=True, data_only=True)
        table = [["" if c is None else str(int(c) if isinstance(c, float) and c.is_integer() else c)
                  for c in row] for row in book.active.iter_rows(values_only=True)]
        book.close()
    else:
        raise ValueError("Only .xlsx and .csv files are supported")
    for i, row in enumerate(table[:20]):
        if any("additionalinfo" in key(c) for c in row):
            headers = [str(c).strip() for c in row]
            return headers, [dict(zip(headers, r)) for r in table[i + 1:] if any(r)]
    raise ValueError("No 'Crime Additional Information' column found in the first 20 rows")


def pick_columns(headers):
    text_cols = [h for h in headers if "additionalinfo" in key(h) or "suspect" in key(h)]
    ref = next((h for h in headers if "acknowledg" in key(h) or "complaintid" in key(h)
                or key(h) in ("ackno", "complaintno", "complaintnumber")), None)
    return ref, text_cols


def analyse(path, ask=x.ask_ollama, use_ai=True):
    headers, rows = read_rows(path)
    ref, text_cols = pick_columns(headers)
    complaints, links = [], defaultdict(set)
    for n, row in enumerate(rows, 1):
        cid = (row.get(ref) or "").strip() if ref else ""
        cid = cid or f"row-{n}"
        indicators, errors, seen = [], [], set()
        for col in text_cols:
            value = str(row.get(col) or "").strip()
            if not value:
                continue
            # The column name is context: "Suspect Instagram ID: @abc"
            text = value if "additionalinfo" in key(col) else f"{col}: {value}"
            # The model only reads free text; patterns handle the structured columns.
            free_text = any(w in key(col) for w in ("additionalinfo", "name", "address"))
            result = x.extract(text, ask, use_ai and free_text)
            if result["ai_error"]:
                errors.append(result["ai_error"])
            for item in result["indicators"]:
                pair = (item["type"], item["value"])
                if pair not in seen:
                    seen.add(pair)
                    indicators.append({**item, "field": col})
                    if not item["type"].startswith("suspect_"):
                        links[pair].add(cid)
        complaints.append({"complaint_id": cid, "indicators": indicators,
                           "ai_error": errors[0] if errors else "", "verified_by_officer": False})
    shared = [{"type": t, "value": v, "complaints": sorted(c)}
              for (t, v), c in links.items() if len(c) > 1]
    shared.sort(key=lambda s: -len(s["complaints"]))
    return {"columns_analysed": text_cols, "complaints": complaints, "shared_indicators": shared}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    report = analyse(sys.argv[1], use_ai="--no-ai" not in sys.argv)
    out = Path(sys.argv[1]).stem + "_indicators.json"
    Path(out).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("Columns analysed:", ", ".join(report["columns_analysed"]))
    print("Complaints:", len(report["complaints"]))
    print("Indicators:", sum(len(c["indicators"]) for c in report["complaints"]))
    print("Shared between complaints:", len(report["shared_indicators"]))
    print("AI failed on:", sum(1 for c in report["complaints"] if c["ai_error"]), "complaints")
    print("Saved:", out)
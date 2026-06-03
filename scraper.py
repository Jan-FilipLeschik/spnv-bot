"""
SPNV Vergabe-Monitor
Prüft wöchentlich die Websites der deutschen SPNV-Aufgabenträger
auf neue Ausschreibungen und Vergaben.
"""

import os
import json
import hashlib
import smtplib
import logging
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

import requests
from bs4 import BeautifulSoup

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

# ── Konfiguration ─────────────────────────────────────────────────────────────

# Basis-Keywords, die für alle Aufgabenträger gelten
BASE_KEYWORDS = [
    "vergabe",
    "ausschreibung",
    "zuschlag",
    "verkehrsvertrag",
    "wettbewerb",
    "spnv-vergabeverfahren",
    "vergabeverfahren",
    "update zu vergabeverfahren",
    "aktuelle ausschreibungen",
]

AUFGABENTRAEGER = [
    # Landesgesellschaften
    {"name": "BEG Bayern",            "url": "https://beg.bahnland-bayern.de",        "keywords": BASE_KEYWORDS},
    {"name": "NVBW Baden-Württemberg","url": "https://www.nvbw.de",                   "keywords": BASE_KEYWORDS},
    {"name": "LNVG Niedersachsen",    "url": "https://www.lnvg.de",                   "keywords": BASE_KEYWORDS},
    {"name": "NASA Sachsen-Anhalt",   "url": "https://www.nasa.de",                   "keywords": BASE_KEYWORDS},
    {"name": "NAH.SH Schleswig-Holstein","url": "https://www.nah.sh",                 "keywords": BASE_KEYWORDS},
    {"name": "VMV Mecklenburg-Vorpommern","url": "https://www.vmv-mbh.de",            "keywords": BASE_KEYWORDS},
    {"name": "BVM Hamburg",           "url": "https://www.hamburg.de/bvm",            "keywords": BASE_KEYWORDS},
    {"name": "TLBV Thüringen",        "url": "https://bau-verkehr.thueringen.de/verkehr/schiene", "keywords": BASE_KEYWORDS},
    {"name": "Bremen Mobilität",      "url": "https://www.bauumwelt.bremen.de/mobilitaet-1471",   "keywords": BASE_KEYWORDS},
    {"name": "VBB Berlin-Brandenburg","url": "https://www.vbb.de",                   "keywords": BASE_KEYWORDS},
    # NRW-Zweckverbände
    {"name": "VRR",                   "url": "https://www.vrr.de",                   "keywords": BASE_KEYWORDS},
    {"name": "go.Rheinland",          "url": "https://wir.gorheinland.com",          "keywords": BASE_KEYWORDS},
    {"name": "NWL Westfalen-Lippe",   "url": "https://www.nwl-info.de",              "keywords": BASE_KEYWORDS},
    # Hessen
    {"name": "RMV",                   "url": "https://www.rmv.de",                   "keywords": BASE_KEYWORDS},
    {"name": "NVV Nordhessen",        "url": "https://www.nvv.de",                   "keywords": BASE_KEYWORDS},
    # Rheinland-Pfalz
    {"name": "SPNV-Nord RLP",         "url": "https://www.spnv-nord.de",             "keywords": BASE_KEYWORDS},
    {"name": "ZÖPNV-Süd RLP",        "url": "https://www.zoepnv-sued.de",           "keywords": BASE_KEYWORDS},
    # Saarland
    {"name": "ZPS Saarland",          "url": "https://www.zps-online.de",            "keywords": BASE_KEYWORDS},
    # Sachsen
    {"name": "VVO Oberelbe",          "url": "https://www.vvo-online.de",            "keywords": BASE_KEYWORDS},
    {"name": "VMS Mittelsachsen",     "url": "https://www.vms.de",                   "keywords": BASE_KEYWORDS},
    {"name": "ZVON Oberlausitz",      "url": "https://www.zvon.de",                  "keywords": BASE_KEYWORDS},
    {"name": "ZVNL Leipzig",          "url": "https://www.zvnl.de",                  "keywords": BASE_KEYWORDS},
    {"name": "ZVV Vogtland",          "url": "https://vogtlandauskunft.de",           "keywords": BASE_KEYWORDS},
    # Niedersachsen Regionalverbände
    {"name": "Regionalverband Braunschweig","url": "https://www.regionalverband-braunschweig.de","keywords": BASE_KEYWORDS},
    # Baden-Württemberg
    {"name": "Verband Region Stuttgart","url": "https://www.region-stuttgart.org",   "keywords": BASE_KEYWORDS},
]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; SPNV-VergabeMonitor/1.0; "
        "+https://github.com/your-org/spnv-bot)"
    )
}
TIMEOUT = 20          # Sekunden
STATE_FILE = Path("state.json")   # Speichert Fingerprints der letzten Prüfung


# ── Hilfsfunktionen ───────────────────────────────────────────────────────────

def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def fingerprint(text: str) -> str:
    """SHA-256 des bereinigten Textes – erkennt Inhaltsänderungen."""
    cleaned = " ".join(text.split())
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def fetch_page(url: str) -> str | None:
    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
        r.raise_for_status()
        return r.text
    except Exception as exc:
        log.warning("Fehler beim Abrufen von %s: %s", url, exc)
        return None


def extract_relevant_snippets(html: str, keywords: list[str]) -> list[dict]:
    """
    Sucht in allen Text-Blöcken (p, li, h2, h3, a) nach Keywords und
    gibt bis zu 10 passende Schnipsel mit Link zurück.
    """
    soup = BeautifulSoup(html, "html.parser")
    snippets = []
    seen = set()

    for tag in soup.find_all(["p", "li", "h2", "h3", "h4", "a", "div"]):
        text = tag.get_text(" ", strip=True)
        low = text.lower()
        if any(kw in low for kw in keywords) and len(text) > 30:
            key = text[:120]
            if key in seen:
                continue
            seen.add(key)
            # nächsten übergeordneten Link suchen
            link_tag = tag if tag.name == "a" else tag.find("a")
            href = ""
            if link_tag and link_tag.get("href"):
                href = link_tag["href"]
            snippets.append({"text": text[:400], "href": href})
            if len(snippets) >= 10:
                break

    return snippets


# ── Kern-Scan ─────────────────────────────────────────────────────────────────

def scan_all() -> list[dict]:
    """
    Prüft alle Aufgabenträger-Websites.
    Gibt nur Einträge zurück, bei denen sich seit dem letzten Lauf etwas
    geändert hat UND relevante Keywords gefunden wurden.
    """
    state = load_state()
    findings = []

    for at in AUFGABENTRAEGER:
        name = at["name"]
        url  = at["url"]
        log.info("Prüfe %-35s  %s", name, url)

        html = fetch_page(url)
        if not html:
            continue

        fp = fingerprint(html)
        old_fp = state.get(url, {}).get("fingerprint", "")

        if fp == old_fp:
            log.info("  → Keine Änderung")
            state[url] = {"fingerprint": fp, "last_checked": datetime.now().isoformat()}
            continue

        # Inhalt hat sich geändert – relevante Schnipsel extrahieren
        snippets = extract_relevant_snippets(html, at["keywords"])

        if snippets:
            log.info("  → %d relevante Treffer gefunden!", len(snippets))
            findings.append({
                "name": name,
                "url": url,
                "snippets": snippets,
            })
        else:
            log.info("  → Änderung, aber keine Vergabe-Keywords")

        state[url] = {"fingerprint": fp, "last_checked": datetime.now().isoformat()}

    save_state(state)
    return findings


# ── E-Mail ────────────────────────────────────────────────────────────────────

def build_email_body(findings: list[dict]) -> tuple[str, str]:
    """Gibt (plain-text, HTML) zurück."""
    date_str = datetime.now().strftime("%d.%m.%Y")

    # ── Plain Text ──
    lines = [f"SPNV Vergabe-Monitor – Wochenbericht {date_str}", "=" * 60, ""]
    for f in findings:
        lines.append(f"▶  {f['name']}")
        lines.append(f"   {f['url']}")
        for s in f["snippets"]:
            lines.append(f"   • {s['text'][:200]}")
            if s["href"]:
                lines.append(f"     → {s['href']}")
        lines.append("")
    plain = "\n".join(lines)

    # ── HTML ──
    rows = ""
    for f in findings:
        snippet_html = ""
        for s in f["snippets"]:
            link = f' – <a href="{s["href"]}">[Link]</a>' if s["href"] else ""
            snippet_html += f"<li>{s['text'][:300]}{link}</li>"
        rows += f"""
        <tr>
          <td style="padding:12px 16px;border-bottom:1px solid #e5e7eb;vertical-align:top">
            <strong>{f['name']}</strong><br>
            <a href="{f['url']}" style="color:#2563eb;font-size:0.85em">{f['url']}</a>
          </td>
          <td style="padding:12px 16px;border-bottom:1px solid #e5e7eb">
            <ul style="margin:0;padding-left:1.2em">{snippet_html}</ul>
          </td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="de"><head><meta charset="UTF-8"></head>
<body style="font-family:Arial,sans-serif;color:#111;max-width:860px;margin:auto">
  <h2 style="background:#1e3a5f;color:#fff;padding:14px 20px;border-radius:6px 6px 0 0;margin:0">
    🚆 SPNV Vergabe-Monitor &nbsp;·&nbsp; {date_str}
  </h2>
  <p style="padding:12px 20px;background:#f0f4ff;margin:0;border:1px solid #c7d7f9">
    Auf <strong>{len(findings)}</strong> Website(s) wurden mögliche neue Vergaben oder
    Ausschreibungen gefunden.
  </p>
  <table style="width:100%;border-collapse:collapse;border:1px solid #e5e7eb;margin-top:16px">
    <thead>
      <tr style="background:#f9fafb">
        <th style="padding:10px 16px;text-align:left;width:28%;border-bottom:2px solid #e5e7eb">Aufgabenträger</th>
        <th style="padding:10px 16px;text-align:left;border-bottom:2px solid #e5e7eb">Gefundene Inhalte</th>
      </tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
  <p style="font-size:0.75em;color:#6b7280;padding:16px 0">
    Automatisch generiert von spnv-bot · Alle Angaben ohne Gewähr
  </p>
</body></html>"""

    return plain, html


def send_email(findings: list[dict]) -> None:
    smtp_host = os.environ["SMTP_HOST"]
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ["SMTP_USER"]
    smtp_pass = os.environ["SMTP_PASS"]
    recipient = os.environ["NOTIFY_EMAIL"]

    plain, html = build_email_body(findings)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[SPNV-Bot] {len(findings)} neue Vergabe-Hinweise – {datetime.now().strftime('%d.%m.%Y')}"
    msg["From"]    = smtp_user
    msg["To"]      = recipient
    msg.attach(MIMEText(plain, "plain", "utf-8"))
    msg.attach(MIMEText(html,  "html",  "utf-8"))

    with smtplib.SMTP(smtp_host, smtp_port) as srv:
        srv.starttls()
        srv.login(smtp_user, smtp_pass)
        srv.sendmail(smtp_user, recipient, msg.as_string())

    log.info("E-Mail an %s gesendet.", recipient)


# ── Einstiegspunkt ────────────────────────────────────────────────────────────

def main() -> None:
    log.info("=== SPNV Vergabe-Monitor gestartet ===")
    findings = scan_all()

    if findings:
        log.info("%d Aufgabenträger mit möglichen neuen Vergaben.", len(findings))
        send_email(findings)
    else:
        log.info("Keine relevanten Änderungen – keine E-Mail wird gesendet.")

    log.info("=== Fertig ===")


if __name__ == "__main__":
    main()

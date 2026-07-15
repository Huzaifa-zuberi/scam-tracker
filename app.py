"""
Scam & Spam Number Tracker
==========================
A phone-number intelligence and community spam-reporting tool.

What it can honestly do (like Truecaller / Hiya / Should I Answer):
  * Identify the REGISTRATION region of a number (country / area / carrier)
    from the number itself -- NOT a live GPS location.
  * Detect the line type (mobile / landline / VoIP / premium-rate). VoIP and
    premium-rate are strong scam signals.
  * Maintain a community database of reported spam/scam numbers and score risk.

What NO software can legitimately do:
  * Pinpoint the live GPS location of an arbitrary phone by its number. That
    requires carrier access or a court order. This app does not pretend to.
"""

import os
import re
import csv
import io
import json
import sqlite3
import hashlib
import urllib.parse
from datetime import datetime, timezone as dt_timezone

import phonenumbers
from phonenumbers import (
    geocoder, carrier, timezone as ph_timezone,
    number_type, PhoneNumberType, NumberParseException,
)
from flask import Flask, request, jsonify, render_template, Response

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "scam_tracker.db")
COORDS_PATH = os.path.join(BASE_DIR, "data", "country_coords.json")
REGION_COORDS_PATH = os.path.join(BASE_DIR, "data", "region_coords.json")

app = Flask(__name__)

with open(COORDS_PATH, "r", encoding="utf-8") as fh:
    COUNTRY_COORDS = json.load(fh)

with open(REGION_COORDS_PATH, "r", encoding="utf-8") as fh:
    REGION_COORDS = json.load(fh)

# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

NUMBER_TYPE_LABELS = {
    PhoneNumberType.FIXED_LINE: "Fixed line (landline)",
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
    PhoneNumberType.TOLL_FREE: "Toll-free",
    PhoneNumberType.PREMIUM_RATE: "Premium-rate",
    PhoneNumberType.SHARED_COST: "Shared cost",
    PhoneNumberType.VOIP: "VoIP / internet",
    PhoneNumberType.PERSONAL_NUMBER: "Personal number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "UAN (corporate)",
    PhoneNumberType.VOICEMAIL: "Voicemail",
    PhoneNumberType.UNKNOWN: "Unknown",
}

REPORT_CATEGORIES = [
    {"id": "robocall", "label": "Robocall / automated", "high": False},
    {"id": "telemarketing", "label": "Telemarketing / unsolicited sales", "high": False},
    {"id": "phishing", "label": "Phishing (fake bank / login)", "high": True},
    {"id": "bank_fraud", "label": "Bank / financial fraud", "high": True},
    {"id": "govt_impersonation", "label": "Govt / tax impersonation", "high": True},
    {"id": "tech_support", "label": "Tech-support scam", "high": True},
    {"id": "investment", "label": "Loan / investment / crypto scam", "high": True},
    {"id": "lottery", "label": "Prize / lottery scam", "high": True},
    {"id": "delivery", "label": "Package / delivery scam", "high": True},
    {"id": "otp_theft", "label": "OTP / verification-code theft", "high": True},
    {"id": "extortion", "label": "Extortion / threats", "high": True},
    {"id": "other", "label": "Other / suspicious", "high": False},
]
CATEGORY_LABELS = {c["id"]: c["label"] for c in REPORT_CATEGORIES}
HIGH_RISK_CATEGORIES = {c["id"] for c in REPORT_CATEGORIES if c["high"]}


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS reports (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            e164       TEXT NOT NULL,
            raw        TEXT,
            country    TEXT,
            category   TEXT NOT NULL,
            comment    TEXT,
            reporter   TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS email_reports (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            email      TEXT NOT NULL,
            category   TEXT NOT NULL,
            comment    TEXT,
            reporter   TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_e164 ON reports(e164)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_email_reports_email ON email_reports(email)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_email_reports_created ON email_reports(created_at)")
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Phone intelligence
# ---------------------------------------------------------------------------

def analyze_number(raw, default_region=None):
    """Parse a phone number and return an intelligence dict, or an error dict."""
    raw = (raw or "").strip()
    if not raw:
        return {"ok": False, "error": "Please enter a phone number."}

    try:
        num = phonenumbers.parse(raw, default_region)
    except NumberParseException as exc:
        msg = str(exc)
        if "Missing or invalid default region" in msg or "INVALID_COUNTRY_CODE" in msg:
            msg = ("Could not detect the country. Include the country code "
                   "(e.g. +1, +44, +91, +92) or pick a default region.")
        return {"ok": False, "error": msg}

    is_valid = phonenumbers.is_valid_number(num)
    is_possible = phonenumbers.is_possible_number(num)
    region_code = phonenumbers.region_code_for_number(num) or default_region
    ntype = number_type(num)

    geo = geocoder.description_for_number(num, "en")
    car = carrier.name_for_number(num, "en")
    tzs = list(ph_timezone.time_zones_for_number(num))

    e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)

    coords = COUNTRY_COORDS.get(region_code) if region_code else None

    country_name = coords["name"] if coords else (region_code or "Unknown")

    # Try to resolve precise region-level coordinates
    matched_region, precise_lat, precise_lon = resolve_precise_coords(geo, region_code)

    # Use precise coords if found, otherwise fall back to country center
    if precise_lat is not None:
        final_lat, final_lon = precise_lat, precise_lon
        location_display = f"{matched_region}, {country_name}" if matched_region else (geo or country_name)
    else:
        final_lat = coords["lat"] if coords else None
        final_lon = coords["lon"] if coords else None
        location_display = geo or country_name

    return {
        "ok": True,
        "raw": raw,
        "e164": e164,
        "international": intl,
        "national": national,
        "country_code": num.country_code,
        "region_code": region_code,
        "country_name": country_name,
        "valid": is_valid,
        "possible": is_possible,
        "type_id": int(ntype),
        "type_label": NUMBER_TYPE_LABELS.get(ntype, "Unknown"),
        "location_desc": location_display,
        "carrier": car or "",
        "timezones": tzs,
        "lat": final_lat,
        "lon": final_lon,
        "matched_region": matched_region or "",
    }


def reputation_for(e164):
    """Return community reputation stats for a normalized number."""
    conn = get_db()
    rows = conn.execute(
        "SELECT category, comment, created_at FROM reports "
        "WHERE e164 = ? ORDER BY created_at DESC",
        (e164,),
    ).fetchall()
    conn.close()

    counts = {}
    for r in rows:
        counts[r["category"]] = counts.get(r["category"], 0) + 1

    return {
        "report_count": len(rows),
        "category_counts": [
            {"id": cid, "label": CATEGORY_LABELS.get(cid, cid), "count": n}
            for cid, n in sorted(counts.items(), key=lambda kv: -kv[1])
        ],
        "recent": [
            {
                "category": CATEGORY_LABELS.get(r["category"], r["category"]),
                "comment": r["comment"] or "",
                "created_at": r["created_at"],
            }
            for r in rows[:8]
        ],
        "has_high_risk_report": any(c in HIGH_RISK_CATEGORIES for c in counts),
    }


def score_risk(info, rep):
    """Combine number metadata + community reports into a 0-100 risk score."""
    score = 0
    reasons = []

    if not info["valid"]:
        score += 40
        reasons.append("Number is not valid / not a recognized format -- often spoofed.")

    tid = info["type_id"]
    if tid == int(PhoneNumberType.PREMIUM_RATE):
        score += 45
        reasons.append("Premium-rate line -- calling back can charge you money.")
    elif tid == int(PhoneNumberType.VOIP):
        score += 25
        reasons.append("VoIP / internet number -- cheap, disposable and easily spoofed by scammers.")
    elif tid == int(PhoneNumberType.PERSONAL_NUMBER):
        score += 12
        reasons.append("Personal-number service -- can mask the real origin.")
    elif tid in (int(PhoneNumberType.SHARED_COST), int(PhoneNumberType.UAN),
                 int(PhoneNumberType.UNKNOWN)):
        score += 10
        reasons.append("Unusual line type for a normal personal caller.")
    elif tid == int(PhoneNumberType.TOLL_FREE):
        score += 5

    rc = rep["report_count"]
    if rc > 0:
        contribution = min(rc * 12, 50)
        score += contribution
        reasons.append(
            f"Reported {rc} time{'s' if rc != 1 else ''} by the community."
        )
    if rep["has_high_risk_report"]:
        score += 15
        reasons.append("Reported for a high-risk fraud category (phishing, financial, etc.).")

    score = max(0, min(100, score))

    if score >= 70:
        band, label = "critical", "Critical risk"
    elif score >= 45:
        band, label = "high", "High risk"
    elif score >= 20:
        band, label = "medium", "Medium risk"
    else:
        band, label = "low", "Low risk"

    if not reasons:
        reasons.append("No scam signals detected. Still, stay cautious with unknown callers.")

    return {"score": score, "band": band, "label": label, "reasons": reasons}


# ---------------------------------------------------------------------------
# Email intelligence
# ---------------------------------------------------------------------------

KNOWN_FREE_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "proton.me", "icloud.com", "mail.com", "zoho.com",
    "yandex.com", "gmx.com", "live.com", "msn.com", "me.com",
    "comcast.net", "verizon.net", "att.net", "sbcglobal.net",
}

KNOWN_DISPOSABLE_DOMAINS = {
    "tempmail.com", "throwaway.email", "guerrillamail.com",
    "mailinator.com", "yopmail.com", "temp-mail.org",
    "fakeinbox.com", "sharklasers.com", "guerrillamailblock.com",
    "grr.la", "dispostable.com", "10minutemail.com",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".work", ".buzz", ".tk", ".ml", ".ga", ".cf",
}


def analyze_email(raw):
    """Analyze an email address for risk signals."""
    raw = (raw or "").strip().lower()
    if not raw:
        return {"ok": False, "error": "Please enter an email address."}

    email_re = r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
    if not re.match(email_re, raw):
        return {"ok": False, "error": "Invalid email format."}

    local, domain = raw.rsplit("@", 1)
    reasons = []
    score = 0

    if domain in KNOWN_FREE_DOMAINS:
        reasons.append("Free email provider -- easy to create anonymously.")
        score += 5
    elif domain in KNOWN_DISPOSABLE_DOMAINS:
        reasons.append("Disposable/temporary email -- strong scam signal.")
        score += 35

    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            reasons.append(f"Suspicious TLD ({tld}) -- commonly used in scam domains.")
            score += 20
            break

    if len(local) > 30:
        reasons.append("Unusually long local part -- may be randomly generated.")
        score += 5

    if re.match(r"^[0-9]+$", local):
        reasons.append("Local part is all digits -- often auto-generated.")
        score += 8

    if re.search(r"(admin|support|helpdesk|noreply|no-reply)", local):
        reasons.append("Impersonates a support/admin address.")
        score += 10

    dot_count = domain.count(".")
    if dot_count > 2:
        reasons.append("Deeply nested subdomain -- may be phishing infrastructure.")
        score += 15

    conn = get_db()
    rows = conn.execute(
        "SELECT category, comment, created_at FROM email_reports "
        "WHERE email = ? ORDER BY created_at DESC",
        (raw,),
    ).fetchall()
    conn.close()

    counts = {}
    for r in rows:
        counts[r["category"]] = counts.get(r["category"], 0) + 1

    rc = len(rows)
    if rc > 0:
        score += min(rc * 12, 50)
        reasons.append(f"Reported {rc} time{'s' if rc != 1 else ''} by the community.")
    if any(c in HIGH_RISK_CATEGORIES for c in counts):
        score += 15
        reasons.append("Reported for a high-risk fraud category.")

    score = max(0, min(100, score))
    if score >= 70:
        band, label = "critical", "Critical risk"
    elif score >= 45:
        band, label = "high", "High risk"
    elif score >= 20:
        band, label = "medium", "Medium risk"
    else:
        band, label = "low", "Low risk"

    if not reasons:
        reasons.append("No obvious scam signals. Still, be cautious with unknown senders.")

    return {
        "ok": True,
        "email": raw,
        "local": local,
        "domain": domain,
        "is_free": domain in KNOWN_FREE_DOMAINS,
        "is_disposable": domain in KNOWN_DISPOSABLE_DOMAINS,
        "report_count": rc,
        "category_counts": [
            {"id": cid, "label": CATEGORY_LABELS.get(cid, cid), "count": n}
            for cid, n in sorted(counts.items(), key=lambda kv: -kv[1])
        ],
        "recent": [
            {
                "category": CATEGORY_LABELS.get(r["category"], r["category"]),
                "comment": r["comment"] or "",
                "created_at": r["created_at"],
            }
            for r in rows[:8]
        ],
        "risk": {"score": score, "band": band, "label": label, "reasons": reasons},
    }


def resolve_precise_coords(geo_description, region_code):
    """Match geocoder description to the most precise coordinates available.

    Strategy:
    1. Exact match in region_coords[country][description]
    2. Substring match (description contains a known region key)
    3. Substring match (a known region key contains the description)
    4. Fallback to country center coords
    """
    if not geo_description or not region_code:
        return None, None, None

    country_regions = REGION_COORDS.get(region_code, {})

    # Exact match
    if geo_description in country_regions:
        coords = country_regions[geo_description]
        return geo_description, coords["lat"], coords["lon"]

    # Description contains a region key (e.g. "New York, NY" contains "New York")
    for key, coords in country_regions.items():
        if key in geo_description:
            return key, coords["lat"], coords["lon"]

    # Region key contains the description (e.g. description "Delhi" matches "Delhi" key)
    desc_lower = geo_description.lower()
    for key, coords in country_regions.items():
        if desc_lower in key.lower():
            return key, coords["lat"], coords["lon"]

    return None, None, None


def client_hash():
    """A non-identifying hash of the reporter, to lightly dedupe / attribute."""
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local")
    return hashlib.sha256(ip.encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------------------
# PDF generation
# ---------------------------------------------------------------------------

def generate_pdf(info, rep, risk):
    """Generate a PDF report for a phone number lookup."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, topMargin=0.5*inch, bottomMargin=0.5*inch)
    styles = getSampleStyleSheet()
    elements = []

    title_style = ParagraphStyle("Title2", parent=styles["Title"], fontSize=18, spaceAfter=12)
    subtitle_style = ParagraphStyle("Sub", parent=styles["Normal"], fontSize=10, textColor=colors.grey, spaceAfter=6)
    section_style = ParagraphStyle("Section", parent=styles["Heading2"], fontSize=13, spaceBefore=16, spaceAfter=8)

    elements.append(Paragraph("Scam & Spam Number Tracker -- Lookup Report", title_style))
    elements.append(Paragraph(f"Generated: {datetime.now(dt_timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", subtitle_style))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph("Risk Assessment", section_style))
    risk_data = [
        ["Score", f"{risk['score']}/100"],
        ["Band", risk["label"]],
    ]
    for r in risk["reasons"]:
        risk_data.append(["Reason", r])
    t = Table(risk_data, colWidths=[1.2*inch, 5*inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.Color(0.92, 0.92, 0.95)),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.8, 0.8, 0.8)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(t)

    elements.append(Paragraph("Number Intelligence", section_style))
    coord_str = ""
    if info.get("lat") is not None and info.get("lon") is not None:
        coord_str = f"{info['lat']:.4f}, {info['lon']:.4f}"
    else:
        coord_str = "N/A"
    detail_data = [
        ["Number (E.164)", info.get("e164", "N/A")],
        ["International", info.get("international", "N/A")],
        ["National", info.get("national", "N/A")],
        ["Valid", "Yes" if info.get("valid") else "No"],
        ["Country", f"{info.get('country_name', 'N/A')} (+{info.get('country_code', '?')})"],
        ["Region", info.get("location_desc", "N/A")],
        ["Line Type", info.get("type_label", "N/A")],
        ["Carrier", info.get("carrier") or "Unknown"],
        ["Coordinates", coord_str],
        ["Timezones", ", ".join(info.get("timezones", [])) or "N/A"],
    ]
    t2 = Table(detail_data, colWidths=[1.5*inch, 4.7*inch])
    t2.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.Color(0.92, 0.92, 0.95)),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.8, 0.8, 0.8)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    elements.append(t2)

    if rep["report_count"] > 0:
        elements.append(Paragraph("Community Reports", section_style))
        rep_data = [["Category", "Count"]]
        for cc in rep["category_counts"]:
            rep_data.append([cc["label"], str(cc["count"])])
        t3 = Table(rep_data, colWidths=[4*inch, 1.5*inch])
        t3.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.Color(0.92, 0.92, 0.95)),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.Color(0.8, 0.8, 0.8)),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        elements.append(t3)

    elements.append(Spacer(1, 20))
    elements.append(Paragraph(
        "Disclaimer: This report is based on publicly available data and community reports. "
        "It is a signal, not proof of wrongdoing.",
        ParagraphStyle("Disclaimer", parent=styles["Normal"], fontSize=8, textColor=colors.grey)
    ))

    doc.build(elements)
    buf.seek(0)
    return buf


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    countries = sorted(
        [{"code": k, "name": v["name"]} for k, v in COUNTRY_COORDS.items()],
        key=lambda c: c["name"],
    )
    return render_template("index.html", categories=REPORT_CATEGORIES, countries=countries)


@app.route("/api/lookup", methods=["POST"])
def api_lookup():
    data = request.get_json(silent=True) or {}
    info = analyze_number(data.get("number"), data.get("region") or None)
    if not info.get("ok"):
        return jsonify(info), 400
    rep = reputation_for(info["e164"])
    risk = score_risk(info, rep)
    return jsonify({"ok": True, "info": info, "reputation": rep, "risk": risk})


@app.route("/api/report", methods=["POST"])
def api_report():
    data = request.get_json(silent=True) or {}
    info = analyze_number(data.get("number"), data.get("region") or None)
    if not info.get("ok"):
        return jsonify(info), 400

    category = (data.get("category") or "").strip()
    if category not in CATEGORY_LABELS:
        return jsonify({"ok": False, "error": "Please choose a valid report category."}), 400

    comment = (data.get("comment") or "").strip()[:500]

    conn = get_db()
    conn.execute(
        "INSERT INTO reports (e164, raw, country, category, comment, reporter, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            info["e164"], info["raw"], info["region_code"], category,
            comment, client_hash(),
            datetime.now(dt_timezone.utc).isoformat(timespec="seconds"),
        ),
    )
    conn.commit()
    conn.close()

    rep = reputation_for(info["e164"])
    risk = score_risk(info, rep)
    return jsonify({"ok": True, "info": info, "reputation": rep, "risk": risk})


@app.route("/api/email-lookup", methods=["POST"])
def api_email_lookup():
    data = request.get_json(silent=True) or {}
    result = analyze_email(data.get("email"))
    if not result.get("ok"):
        return jsonify(result), 400
    return jsonify(result)


@app.route("/api/email-report", methods=["POST"])
def api_email_report():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not email or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return jsonify({"ok": False, "error": "Invalid email address."}), 400

    category = (data.get("category") or "").strip()
    if category not in CATEGORY_LABELS:
        return jsonify({"ok": False, "error": "Please choose a valid report category."}), 400

    comment = (data.get("comment") or "").strip()[:500]

    conn = get_db()
    conn.execute(
        "INSERT INTO email_reports (email, category, comment, reporter, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (email, category, comment, client_hash(),
         datetime.now(dt_timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()

    return jsonify({"ok": True, "message": "Email report submitted."})


@app.route("/api/stats")
def api_stats():
    date_from = request.args.get("from", "")
    date_to = request.args.get("to", "")

    conn = get_db()

    where_phone = ""
    where_email = ""
    params_phone = []
    params_email = []

    if date_from:
        where_phone += " AND created_at >= ?"
        where_email += " AND created_at >= ?"
        params_phone.append(date_from)
        params_email.append(date_from)
    if date_to:
        where_phone += " AND created_at <= ?"
        where_email += " AND created_at <= ?"
        params_phone.append(date_to + "T23:59:59")
        params_email.append(date_to + "T23:59:59")

    total = conn.execute(
        f"SELECT COUNT(*) AS c FROM reports WHERE 1=1 {where_phone}", params_phone
    ).fetchone()["c"]
    total_email = conn.execute(
        f"SELECT COUNT(*) AS c FROM email_reports WHERE 1=1 {where_email}", params_email
    ).fetchone()["c"]
    distinct = conn.execute(
        f"SELECT COUNT(DISTINCT e164) AS c FROM reports WHERE 1=1 {where_phone}", params_phone
    ).fetchone()["c"]

    top = conn.execute(
        f"""
        SELECT e164, country, COUNT(*) AS reports,
               MAX(created_at) AS last_seen
        FROM reports WHERE 1=1 {where_phone}
        GROUP BY e164
        ORDER BY reports DESC, last_seen DESC LIMIT 12
        """, params_phone
    ).fetchall()

    recent = conn.execute(
        f"SELECT e164, country, category, comment, created_at "
        f"FROM reports WHERE 1=1 {where_phone} "
        f"ORDER BY created_at DESC LIMIT 10", params_phone
    ).fetchall()

    recent_email = conn.execute(
        f"SELECT email, category, comment, created_at "
        f"FROM email_reports WHERE 1=1 {where_email} "
        f"ORDER BY created_at DESC LIMIT 10", params_email
    ).fetchall()

    by_country = conn.execute(
        f"SELECT country, COUNT(*) AS reports, COUNT(DISTINCT e164) AS numbers "
        f"FROM reports WHERE country IS NOT NULL {where_phone} "
        f"GROUP BY country ORDER BY reports DESC", params_phone
    ).fetchall()
    conn.close()

    def top_row(r):
        return {
            "e164": r["e164"],
            "country": r["country"],
            "reports": r["reports"],
            "last_seen": r["last_seen"],
        }

    map_points = []
    for r in by_country:
        coords = COUNTRY_COORDS.get(r["country"])
        if coords:
            map_points.append({
                "country": r["country"],
                "name": coords["name"],
                "lat": coords["lat"],
                "lon": coords["lon"],
                "reports": r["reports"],
                "numbers": r["numbers"],
            })

    return jsonify({
        "ok": True,
        "totals": {"reports": total, "numbers": distinct, "email_reports": total_email},
        "top": [top_row(r) for r in top],
        "recent": [
            {
                "e164": r["e164"],
                "country": r["country"],
                "category": CATEGORY_LABELS.get(r["category"], r["category"]),
                "comment": r["comment"] or "",
                "created_at": r["created_at"],
            }
            for r in recent
        ],
        "recent_email": [
            {
                "email": r["email"],
                "category": CATEGORY_LABELS.get(r["category"], r["category"]),
                "comment": r["comment"] or "",
                "created_at": r["created_at"],
            }
            for r in recent_email
        ],
        "map_points": map_points,
    })


@app.route("/api/export")
def api_export():
    """Export reports as JSON or CSV."""
    fmt = request.args.get("format", "json")
    conn = get_db()
    rows = conn.execute(
        "SELECT e164, raw, country, category, comment, created_at FROM reports ORDER BY created_at DESC"
    ).fetchall()
    conn.close()

    data = [
        {
            "e164": r["e164"], "raw": r["raw"], "country": r["country"],
            "category": CATEGORY_LABELS.get(r["category"], r["category"]),
            "comment": r["comment"] or "", "created_at": r["created_at"],
        }
        for r in rows
    ]

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=["e164", "raw", "country", "category", "comment", "created_at"])
        writer.writeheader()
        writer.writerows(data)
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=scam_reports.csv"},
        )

    return Response(
        json.dumps(data, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=scam_reports.json"},
    )


@app.route("/api/pdf", methods=["POST"])
def api_pdf():
    """Generate and return a PDF report for a lookup."""
    data = request.get_json(silent=True) or {}
    info = analyze_number(data.get("number"), data.get("region") or None)
    if not info.get("ok"):
        return jsonify(info), 400
    rep = reputation_for(info["e164"])
    risk = score_risk(info, rep)
    pdf_buf = generate_pdf(info, rep, risk)
    return Response(
        pdf_buf.getvalue(),
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=report_{info['e164']}.pdf"},
    )


@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "service": "scam-tracker"})


# ---------------------------------------------------------------------------
# OSINT - Phone number owner intelligence
# ---------------------------------------------------------------------------

def generate_osint_links(info):
    """Generate OSINT search links and queries for a phone number."""
    e164 = info.get("e164", "")
    raw = info.get("raw", "")
    national = info.get("national", "")
    intl = info.get("international", "")
    country = info.get("country_name", "")
    carrier_name = info.get("carrier", "")
    region = info.get("location_desc", "")

    # Clean format for searching (no + or spaces)
    clean = re.sub(r"[^\d]", "", raw)
    clean_with_spaces = intl

    # Google dork queries
    google_dorks = [
        {"label": "Exact number", "query": f'"{e164}"'},
        {"label": "National format", "query": f'"{national}"'},
        {"label": "With spaces", "query": f'"{clean_with_spaces}"'},
        {"label": "No-country format", "query": f'"{clean}"'},
        {"label": "Number + scam", "query": f'"{e164}" scam OR fraud OR spam'},
        {"label": "Number + complaint", "query": f'"{national}" complaint OR report'},
    ]

    # Social media & messaging platform searches
    social_platforms = [
        {
            "name": "WhatsApp",
            "icon": "💬",
            "url": f"https://wa.me/{clean}",
            "note": "Check if number is on WhatsApp (shows profile pic/name)",
        },
        {
            "name": "Telegram",
            "icon": "✈️",
            "url": f"https://t.me/{clean}",
            "note": "Check if number has a Telegram account",
        },
        {
            "name": "Truecaller",
            "icon": "📞",
            "url": f"https://www.truecaller.com/search/{info.get('region_code', '').lower()}/{clean}",
            "note": "Crowd-sourced caller ID (may show name)",
        },
        {
            "name": "Facebook",
            "icon": "👤",
            "url": f"https://www.facebook.com/search/people/?q={clean}",
            "note": "Search for profile linked to this number",
        },
        {
            "name": "Instagram",
            "icon": "📷",
            "url": f"https://www.instagram.com/accounts/login/?next=/explore/search/keyword/?q={clean}",
            "note": "Search Instagram accounts",
        },
        {
            "name": "LinkedIn",
            "icon": "💼",
            "url": f"https://www.linkedin.com/search/results/all/?keywords={clean}",
            "note": "Professional profiles linked to this number",
        },
        {
            "name": "Twitter / X",
            "icon": "🐦",
            "url": f"https://twitter.com/search?q={urllib.parse.quote(clean)}",
            "note": "Tweets and profiles mentioning this number",
        },
        {
            "name": "TikTok",
            "icon": "🎵",
            "url": f"https://www.tiktok.com/search?q={clean}",
            "note": "TikTok accounts linked to this number",
        },
        {
            "name": "Snapchat",
            "icon": "👻",
            "url": f"https://www.snapchat.com/add/{clean}",
            "note": "Check if number has a Snapchat account",
        },
        {
            "name": "Viber",
            "icon": "📱",
            "url": f"viber://add?number={clean}",
            "note": "Check Viber account (app may open)",
        },
    ]

    # Search engines & reverse lookup
    search_engines = [
        {
            "name": "Google",
            "icon": "🔍",
            "url": f"https://www.google.com/search?q={urllib.parse.quote(e164)}",
        },
        {
            "name": "Bing",
            "icon": "🔍",
            "url": f"https://www.bing.com/search?q={urllib.parse.quote(e164)}",
        },
        {
            "name": "DuckDuckGo",
            "icon": "🦆",
            "url": f"https://duckduckgo.com/?q={urllib.parse.quote(e164)}",
        },
        {
            "name": "Yandex",
            "icon": "🔍",
            "url": f"https://yandex.com/search/?text={urllib.parse.quote(e164)}",
        },
        {
            "name": "Yahoo",
            "icon": "🔍",
            "url": f"https://search.yahoo.com/search?p={urllib.parse.quote(e164)}",
        },
    ]

    # Reverse phone lookup services
    reverse_lookup = [
        {
            "name": "Truecaller",
            "icon": "📞",
            "url": f"https://www.truecaller.com/search/{info.get('region_code', '').lower()}/{clean}",
        },
        {
            "name": "Whitepages",
            "icon": "📄",
            "url": f"https://www.whitepages.com/phone/{clean}",
        },
        {
            "name": "Spokeo",
            "icon": "🔎",
            "url": f"https://www.spokeo.com/phone-number/{clean}",
        },
        {
            "name": "BeenVerified",
            "icon": "✅",
            "url": f"https://www.beenverified.com/phone/{clean}",
        },
        {
            "name": "CallerID Test",
            "icon": "📋",
            "url": f"https://calleridtest.com/Result.aspx?Number={clean}",
        },
        {
            "name": "WhoCalledMe",
            "icon": "❓",
            "url": f"https://www.whocalled.us/numbers/{clean}",
        },
        {
            "name": "Should I Answer",
            "icon": "⚠️",
            "url": f"https://www.shouldianswer.com/search?query={clean}",
        },
        {
            "name": "NumLookup",
            "icon": "🔢",
            "url": f"https://www.numlookup.com/lookup?number={clean}",
        },
    ]

    # Data breach check
    breach_check = [
        {
            "name": "Have I Been Pwned (Phone)",
            "icon": "🔓",
            "url": f"https://haveibeenpwned.com/unifiedsearch/{urllib.parse.quote(clean)}",
            "note": "Check if number was in known data breaches",
        },
    ]

    return {
        "e164": e164,
        "national": national,
        "international": intl,
        "country": country,
        "carrier": carrier_name,
        "region": region,
        "google_dorks": google_dorks,
        "social_platforms": social_platforms,
        "search_engines": search_engines,
        "reverse_lookup": reverse_lookup,
        "breach_check": breach_check,
    }


@app.route("/api/osint", methods=["POST"])
def api_osint():
    """Generate OSINT search links for a phone number."""
    data = request.get_json(silent=True) or {}
    info = analyze_number(data.get("number"), data.get("region") or None)
    if not info.get("ok"):
        return jsonify(info), 400
    osint = generate_osint_links(info)
    return jsonify({"ok": True, "osint": osint, "info": info})


if __name__ == "__main__":
    init_db()
    print("Scam & Spam Number Tracker running on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)

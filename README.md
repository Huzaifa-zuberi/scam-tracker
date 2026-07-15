# Scam & Spam Number Tracker

A phone-number and email intelligence tool with community spam-reporting. Enter any phone
number or email address and instantly see its **registration region, carrier, line type**, and a
**risk score** built from both metadata and a community database of reported scam numbers.

## What this can and can't do (read this)

**It CAN** (this is exactly what Truecaller, Hiya and "Should I Answer" do):

- Identify the **registration region** of a number -- country, area, and carrier.
- Detect the **line type**: mobile, landline, **VoIP**, toll-free, or **premium-rate**.
- Analyze **email addresses** for disposable domains, suspicious TLDs, and risk signals.
- Maintain a **community reputation database** -- report numbers/emails, look them up,
  and get a combined risk score.
- **Export reports** as PDF, JSON, or CSV.
- **Search history** with local browser storage.
- **Dark / Light / High-Contrast** theme support.

**It CANNOT** -- and no legitimate software can:

- Pinpoint the **live GPS location** of an arbitrary phone from its number.

## Features

- **Phone intelligence** -- validity, E.164 / international / national formats,
  country, region description, carrier, time zone, and line type.
- **Email intelligence** -- domain analysis, disposable/free email detection,
  suspicious TLD detection, local-part analysis.
- **Risk scoring (0-100)** -- combines metadata signals and community reports
  into a Low to Critical band with plain-English reasons.
- **Community reporting** -- flag numbers/emails under categories like phishing,
  bank fraud, OTP theft, tech-support scam, etc.
- **PDF report generation** -- download a formatted PDF of any phone lookup.
- **JSON/CSV export** -- download all community reports.
- **Date-range filtering** -- filter the dashboard by report date.
- **Search history** -- recently looked-up numbers saved locally.
- **Dashboard & map** -- most-reported numbers, live feed, world map (Leaflet).
- **Theme toggle** -- Dark, Light, and High-Contrast modes.

## Tech

- **Backend:** Python + Flask, SQLite (auto-created), Google's
  [libphonenumber](https://github.com/daviddrysdale/python-phonenumbers),
  [ReportLab](https://www.reportlab.com/) for PDF generation.
- **Frontend:** vanilla HTML/CSS/JS + Leaflet map.

## Run it

```bash
cd scam-tracker
pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000.

## API

| Method | Endpoint          | Body / Query                                  | Purpose                       |
|--------|-------------------|-----------------------------------------------|-------------------------------|
| POST   | `/api/lookup`     | `{number, region?}`                           | Full phone intelligence + risk|
| POST   | `/api/report`     | `{number, region?, category, comment?}`       | Add a phone report            |
| POST   | `/api/email-lookup` | `{email}`                                  | Email intelligence + risk     |
| POST   | `/api/email-report` | `{email, category, comment?}`              | Add an email report           |
| POST   | `/api/pdf`        | `{number, region?}`                           | Download PDF report           |
| GET    | `/api/stats`      | `?from=&to=`                                  | Dashboard + map data          |
| GET    | `/api/export`     | `?format=json\|csv`                           | Export all reports            |
| GET    | `/api/health`     |                                               | Health check                  |

## Responsible use

This is a **defensive, consumer-protection** tool. Community reputation is a
*signal, not proof* -- a number appearing here is not confirmation of wrongdoing.
Use it to screen unknown callers, not to harass or accuse.

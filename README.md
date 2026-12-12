# Email Threat Platform

[![CI](https://github.com/Geltrax69/email-threat-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/Geltrax69/email-threat-platform/actions/workflows/ci.yml)

**Explainable email threat detection, `Received`-header geolocation, and
forensic reporting — in one local tool with zero dependencies.**

Paste or upload a `.eml` file and get, in one report:

1. **Threat detection** — an explainable score (0–100) with verdict
   SAFE / SUSPICIOUS / HIGH, and the exact reasons with evidence.
2. **Geolocation** — where the email actually came from, hop by hop
   from its `Received` headers, with an OpenStreetMap link per hop.
3. **Forensic intelligence** — a deterministic case ID, a chronological
   timeline, deduplicated indicators of compromise (IPs, domains, URLs,
   file hashes), and a hash-linked evidence chain, downloadable as JSON
   or Markdown.

## Screenshots

Real captures of the running dashboard (offline geolocation mode) using
only the bundled synthetic samples:

![Dashboard — submit an email](docs/screenshots/dashboard.png)

| Phishing sample — HIGH 99.7 | Legit sample — SAFE 10.0 |
| --- | --- |
| ![Phishing sample result: HIGH verdict with explainable reasons, geolocation hops and IOCs](docs/screenshots/phishing-result.png) | ![Legit sample result: SAFE verdict with no strong threat signals](docs/screenshots/legit-result.png) |

The Markdown forensic report for the phishing sample is committed as
[`docs/sample-report.md`](docs/sample-report.md) — exactly what the
**Download report (Markdown)** button produces.

## Run it

No dependencies, no build step. Python 3.10+ only.

```bash
git clone https://github.com/Geltrax69/email-threat-platform.git
cd email-threat-platform
sh run.sh            # http://localhost:8000
# or:  PORT=8080 python3 backend/server.py
# fully offline (no ip-api.com lookups):  GEO_ONLINE=0 sh run.sh
```

Then open http://localhost:8000, click **Load phishing sample** (or
**Load legit sample**), and hit **Analyze email**. The bundled samples
are synthetic (`.example` domains): the phishing sample scores
**HIGH 99.7**, the legit sample **SAFE 10.0**.

To test the API directly:

```bash
curl -s http://localhost:8000/api/health
python3 - << 'PY'
import json, urllib.request
raw = open("samples/phishing.eml").read()
req = urllib.request.Request(
    "http://localhost:8000/api/analyze",
    data=json.dumps({"raw": raw}).encode(),
    headers={"Content-Type": "application/json"},
)
r = json.loads(urllib.request.urlopen(req).read())
print(r["case_id"], r["verdict"], r["score"])
PY
```

Endpoints: `GET /` (dashboard), `GET /api/health`,
`GET /api/sample?name=phishing|legit`, `POST /api/analyze`,
`POST /api/report.md`.

## How scoring works — honestly labelled

The scoring layer (`backend/engine/ai.py`) is an **explainable weighted
ensemble**, not a trained neural network: each interpretable feature
(sender brand mismatch, lookalike domain, link text-vs-destination
mismatch, shortener, IP link, Reply-To mismatch, SPF/DKIM/DMARC
failure, urgency language, credential request, risky attachment,
executive impersonation, …) has a documented weight, and the score is
`sigmoid(bias + Σ weight × feature) × 100`. Every point of the score
traces to a feature and its evidence — which is what a forensic tool
needs. A black-box verdict would not be auditable.

An LLM second-opinion hook exists but is **off by default and
unimplemented on purpose**: wiring one means sending email content to
a third party, which a forensic tool must never do silently. See
`ai.py: llm_opinion()` for what enabling it would require.

Scoring bands: **SAFE < 30, SUSPICIOUS 30–59, HIGH ≥ 60**
(HIGH = do not open).

## Geolocation — honestly labelled

- Private / reserved / documentation IPs are labelled as such, never
  mapped to a fake country.
- A small offline database covers only well-known public DNS
  resolvers (8.8.8.8, 1.1.1.1, …). Everything else is "unknown" in
  offline mode.
- On the server, online lookup is on by default (`GEO_ONLINE=0` to
  disable): it queries ip-api.com with a 4-second timeout, cached per
  IP. Tests never use the network.

## Safety

- Attachments are **hashed, never opened or executed**.
- URLs from emails are **never fetched** by the backend and are
  rendered as **plain text, never clickable links**, by the frontend.
- Sample emails use `.example` / `evil.example` domains, so nothing in
  this repo points at a real malicious site.
- Analysis runs locally; email content is not sent anywhere. The only
  optional outbound call is the ip-api.com geolocation lookup for
  `Received`-header IPs (disable with `GEO_ONLINE=0`).

## Tech stack

- **Backend:** Python 3 standard library only (`http.server`, `email`,
  `hashlib`, …) — no pip installs.
- **Frontend:** vanilla HTML/CSS/JS, no framework, no build step.
- **Tests:** `unittest`, no network.

## Layout

```
backend/server.py          stdlib HTTP server: dashboard + /api/*
backend/engine/
  email_parser.py          headers, Received hops, auth, body, links, attachments, IOCs
  threat_engine.py         features -> reasons (with evidence)
  ai.py                    explainable weighted ensemble + (disabled) LLM hook
  geolocation.py           Received-IP geolocation, offline + optional ip-api.com
  forensic.py              case ID, timeline, evidence chain, JSON + Markdown report
frontend/                  dashboard (index.html, app.js, styles.css)
samples/                   phishing.eml (HIGH, 99.7) and legit.eml (SAFE, 10.0)
tests/test_engine.py       10 unit tests, no network, no dependencies
docs/screenshots/          dashboard captures (synthetic samples only)
docs/sample-report.md      sample forensic report for samples/phishing.eml
run.sh                     start script
```

## Tests

```bash
python3 -m unittest discover -s tests -v
# 10 tests: parser (both samples), threat (phishing HIGH, legit SAFE,
# lookalike SUSPICIOUS, link mismatch), geolocation (private /
# offline-known / offline-unknown), forensic (deterministic case ID,
# hash chain, markdown report)
```

## Limitations

- Heuristic / ensemble only: a novel attack that avoids every signal
  will score low. This complements, not replaces, your mail provider's
  filters and a real sandbox / threat-intel feed.
- Geolocation from `Received` headers can be spoofed by the first hop;
  the earliest hop is the least trustworthy, and the report says so by
  showing the full chain, not just the origin.
- No user accounts, no persistence, no multi-user cases yet — reports
  are generated per analysis and downloaded by you.

## Possible next steps (not built yet)

- A real trained classifier on top of the feature vector, with its
  training data and evaluation documented.
- Case persistence (SQLite), bulk .eml import, and VirusTotal /
  AbuseIPDB enrichment behind API keys.
- PDF forensic reports and STIX 2.1 IOC export.

## License

[MIT](LICENSE)

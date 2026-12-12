"""Forensic report: case ID, timeline, evidence chain, IOCs, recommendations.

The evidence chain links hashes so tampering is visible: each entry's
hash covers the previous entry's hash plus its own content hash.
"""
from __future__ import annotations

import hashlib
import json


def build_forensic_report(parsed: dict, threat: dict, geo_hops: list[dict], iocs: list[dict]) -> dict:
    raw_hash = parsed["raw_sha256"]
    case_id = "CASE-" + raw_hash[:12].upper()

    # Timeline: Received hops, chronological, only hops with data.
    timeline = []
    for i, hop in enumerate(geo_hops):
        geo = hop.get("geo", {})
        place = ", ".join(p for p in [geo.get("city"), geo.get("region"), geo.get("country")] if p)
        timeline.append({
            "step": i + 1,
            "from": hop.get("from", ""),
            "by": hop.get("by", ""),
            "ip": hop.get("ip", ""),
            "date": hop.get("date"),
            "location": place or (geo.get("note") or "Unknown"),
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
        })

    # Evidence chain.
    chain = []
    prev = "0" * 64
    entries = [("raw-email", raw_hash)] + [(f"attachment:{a['filename']}", a["sha256"]) for a in parsed["attachments"]]
    for kind, content_hash in entries:
        link_hash = hashlib.sha256((prev + content_hash).encode()).hexdigest()
        chain.append({"kind": kind, "content_sha256": content_hash, "chain_sha256": link_hash, "previous_chain_sha256": prev})
        prev = link_hash

    origin = next((h for h in geo_hops if h.get("ip")), None)
    origin_geo = (origin or {}).get("geo", {}) if origin else {}

    return {
        "case_id": case_id,
        "verdict": threat["verdict"],
        "score": threat["score"],
        "do_not_open": threat["do_not_open"],
        "sender": {"name": parsed["from_name"], "address": parsed["from_addr"], "domain": parsed["from_domain"],
                   "reply_to": parsed["reply_to_addr"]},
        "subject": parsed["subject"],
        "date": parsed["date"],
        "message_id": parsed["message_id"],
        "auth": parsed["auth"],
        "threat": threat,
        "timeline": timeline,
        "origin_ip": (origin or {}).get("ip", ""),
        "origin_location": ", ".join(p for p in [origin_geo.get("city"), origin_geo.get("region"), origin_geo.get("country")] if p) or None,
        "origin_geo": origin_geo,
        "iocs": iocs,
        "attachments": parsed["attachments"],
        "links": parsed["links"],
        "evidence_chain": chain,
        "raw_sha256": raw_hash,
    }


def report_to_markdown(report: dict) -> str:
    lines = [
        f"# Forensic Report — {report['case_id']}",
        "",
        f"**Verdict:** {report['verdict']} (score {report['score']}/100)",
        f"**Subject:** {report['subject']}",
        f"**From:** {report['sender']['name']} <{report['sender']['address']}>",
        f"**Date:** {report['date']}",
        f"**Origin IP:** {report['origin_ip'] or 'unknown'} — {report['origin_location'] or 'location unknown'}",
        f"**Auth:** SPF={report['auth']['spf']}, DKIM={report['auth']['dkim']}, DMARC={report['auth']['dmarc']}",
        "",
        "## Reasons",
    ]
    for r in report["threat"]["reasons"]:
        lines.append(f"- [{r['category']}] {r['message']} (evidence: {r['evidence'] or '—'})")
    lines += ["", "## Timeline (Received hops, chronological)"]
    for t in report["timeline"]:
        lines.append(f"{t['step']}. {t['from'] or '?'} → {t['by'] or '?'} — {t['ip'] or 'no IP'} — {t['location']} — {t['date'] or 'no date'}")
    lines += ["", "## Indicators of Compromise"]
    for ioc in report["iocs"]:
        lines.append(f"- {ioc['type']}: {ioc['value']} (from {ioc['source']})")
    lines += ["", "## Recommendations"]
    for rec in report["threat"]["recommendations"]:
        lines.append(f"- {rec}")
    lines += ["", "## Evidence chain", f"Raw email SHA-256: `{report['raw_sha256']}`"]
    for e in report["evidence_chain"]:
        lines.append(f"- {e['kind']}: chain `{e['chain_sha256'][:16]}…`")
    lines += ["", "_Generated locally by email-threat-platform. Heuristic verdict, not proof._"]
    return "\n".join(lines)


def analyze(parsed: dict, threat: dict, geo_hops: list[dict], iocs: list[dict]) -> dict:
    report = build_forensic_report(parsed, threat, geo_hops, iocs)
    report["markdown"] = report_to_markdown(report)
    return report

"""Email parsing: headers, Received hops, auth results, body, links, attachments.

Standard library only. Never executes anything from the email — attachments
are hashed, not opened, and URLs are returned as text (never fetched).
"""
from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _clean_url(url: str) -> str:
    return url.rstrip(".,);]>'\"")


def parse_received(header_value: str) -> dict:
    """Parse one Received: header into from/by/ip/date (best effort)."""
    ips = IP_RE.findall(header_value or "")
    # Prefer the IP in brackets after 'from', else the first IP.
    m = re.search(r"from\s+\S+\s+\[([^\]]+)\]", header_value or "", re.IGNORECASE)
    ip = m.group(1) if m else (ips[0] if ips else "")
    frm = re.search(r"from\s+([^\s\[]+)", header_value or "", re.IGNORECASE)
    by = re.search(r"\bby\s+([^\s;]+)", header_value or "", re.IGNORECASE)
    date = None
    try:
        # Received dates are after the last ';'
        tail = (header_value or "").rsplit(";", 1)[-1].strip()
        date = parsedate_to_datetime(tail).isoformat() if tail else None
    except Exception:
        date = None
    return {
        "raw": header_value or "",
        "from": frm.group(1) if frm else "",
        "by": by.group(1) if by else "",
        "ip": ip,
        "date": date,
    }


def parse_email(raw: str) -> dict:
    """Parse raw .eml text into a structured, analysis-ready dict."""
    raw_bytes = raw.encode("utf-8", errors="replace")
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    def hdr(name: str) -> str:
        v = msg.get(name)
        return str(v) if v is not None else ""

    from_name, from_addr = parseaddr(hdr("From"))
    reply_name, reply_addr = parseaddr(hdr("Reply-To"))

    received_top_down = [str(v) for v in msg.get_all("Received", [])]
    hops_top_down = [parse_received(v) for v in received_top_down]
    # Chronological order = reverse of header order.
    hops = list(reversed(hops_top_down))

    body_text_parts: list[str] = []
    html_links: list[dict] = []
    attachments: list[dict] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": part.get_filename() or "unnamed",
                "content_type": ctype,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
            continue
        if ctype == "text/plain":
            try:
                body_text_parts.append(part.get_content())
            except Exception:
                pass
        elif ctype == "text/html":
            try:
                html = part.get_content()
            except Exception:
                html = ""
            for m in re.finditer(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.IGNORECASE | re.DOTALL):
                text = re.sub(r"<[^>]+>", "", m.group(2)).strip()
                html_links.append({"text": text, "href": _clean_url(m.group(1))})

    body_text = "\n".join(body_text_parts)
    # URLs mentioned in plain text, plus HTML hrefs.
    text_urls = [{"text": _clean_url(u), "href": _clean_url(u)} for u in URL_RE.findall(body_text)]
    links = html_links + [u for u in text_urls if u["href"] not in {h["href"] for h in html_links}]

    auth = hdr("Authentication-Results")
    def auth_result(kind: str) -> str:
        m = re.search(rf"\b{kind}=(\w+)", auth, re.IGNORECASE)
        return m.group(1).lower() if m else "none"

    return {
        "from_name": from_name,
        "from_addr": from_addr,
        "from_domain": from_addr.rsplit("@", 1)[-1].lower() if "@" in from_addr else "",
        "reply_to_addr": reply_addr,
        "reply_to_domain": reply_addr.rsplit("@", 1)[-1].lower() if "@" in reply_addr else "",
        "subject": hdr("Subject"),
        "date": hdr("Date"),
        "message_id": hdr("Message-ID"),
        "body_text": body_text,
        "links": links,
        "attachments": attachments,
        "received_hops": hops,
        "auth": {"spf": auth_result("spf"), "dkim": auth_result("dkim"), "dmarc": auth_result("dmarc")},
        "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "headers": {k: str(v) for k, v in msg.items()},
    }


def extract_iocs(parsed: dict) -> list[dict]:
    """Deduplicated indicators of compromise, with their source."""
    seen: set[tuple[str, str]] = set()
    iocs: list[dict] = []

    def add(kind: str, value: str, source: str):
        key = (kind, value.lower())
        if value and key not in seen:
            seen.add(key)
            iocs.append({"type": kind, "value": value, "source": source})

    for hop in parsed["received_hops"]:
        if hop["ip"]:
            add("ip", hop["ip"], "Received header")
    for link in parsed["links"]:
        add("url", link["href"], "email link")
        m = DOMAIN_RE.search(link["href"] or "")
        if m:
            add("domain", m.group(0).lower(), "email link")
    for addr in set(EMAIL_RE.findall(parsed["body_text"])):
        add("email", addr, "email body")
    if parsed["from_addr"]:
        add("email", parsed["from_addr"], "From header")
    if parsed["reply_to_addr"]:
        add("email", parsed["reply_to_addr"], "Reply-To header")
    for att in parsed["attachments"]:
        add("file_hash", att["sha256"], f"attachment {att['filename']}")
    return iocs

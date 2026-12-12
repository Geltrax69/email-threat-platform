"""Threat analysis: turn a parsed email into features, a score, and reasons.

Each reason carries its evidence (the actual sender domain, link, or
phrase), so an analyst can verify it instead of trusting a number.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from .ai import score_features, verdict_for

BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "meta.com"],
    "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com"],
}
FREE_MAIL = {"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "proton.me", "protonmail.com", "mail.com", "gmx.com", "aol.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc"}
SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".buzz", ".tk", ".ml", ".ga", ".cf", ".work"}
RISKY_EXTS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".html", ".htm", ".iso", ".zip", ".rar"}
URGENCY = [r"urgent", r"immediately", r"within 24 hours", r"account (will be )?suspended",
           r"account (will be )?closed", r"verify your account", r"action required",
           r"password (has )?expired", r"security alert", r"unusual activity"]
CREDENTIAL = [r"enter your password", r"confirm your password", r"provide your (otp|pin)",
              r"share your verification code", r"send us your password"]
EXECUTIVE = re.compile(r"\b(ceo|cfo|cto|chief executive|president|managing director|finance director)\b", re.I)
SUPPORT_POSE = re.compile(r"\b(support|security|team|service|bank|helpdesk)\b", re.I)


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _strip_www(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def _registrable(host: str) -> str:
    parts = _strip_www(host).split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _lev(a: str, b: str) -> int:
    if not a:
        return len(b)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _brand_in(text: str) -> list[str]:
    t = (text or "").lower()
    return [b for b in BRANDS if b in t]


def _is_official(domain: str, brand: str) -> bool:
    d = _strip_www(domain)
    return any(d == o or d.endswith("." + o) for o in BRANDS.get(brand, []))


def _is_lookalike(domain: str, brand: str) -> bool:
    d = _strip_www(domain)
    official = BRANDS.get(brand, [None])[0]
    if not official or d == official or d.endswith("." + official):
        return False
    core, official_core = _registrable(d).split(".")[0], official.split(".")[0]
    if core == official_core or official_core in core or core in official_core:
        return True
    return len(core) >= 4 and _lev(core, official_core) <= 2


def _domain_in_text(text: str) -> str:
    m = re.search(r"([a-z0-9-]+\.)+[a-z]{2,}", text or "", re.I)
    return _strip_www(m.group(0).lower()) if m else ""


def analyze_threat(parsed: dict) -> dict:
    features: dict[str, float] = {}
    reasons: list[dict] = []

    def flag(name: str, category: str, message: str, evidence: str = ""):
        features[name] = 1.0
        reasons.append({"feature": name, "category": category, "message": message, "evidence": evidence})

    from_domain, from_name = parsed["from_domain"], parsed["from_name"]
    combined = f"{parsed['subject']}\n{parsed['body_text']}"

    # --- Spoofing -------------------------------------------------------
    if from_domain:
        for brand in _brand_in(from_name):
            if not _is_official(from_domain, brand):
                if _is_lookalike(from_domain, brand):
                    flag("sender_lookalike", "spoofing",
                         f"Claims to be {brand} but was sent from lookalike domain '{from_domain}'.", from_domain)
                else:
                    flag("sender_brand_mismatch", "spoofing",
                         f"Claims to be {brand} but was sent from '{from_domain}', not an official {brand} domain.", from_domain)
        if from_domain in FREE_MAIL and SUPPORT_POSE.search(from_name):
            flag("free_mail_support_pose", "spoofing",
                 f"Sent from a free mailbox ({from_domain}) while posing as a support/security team.", from_domain)
        if EXECUTIVE.search(from_name) and (from_domain in FREE_MAIL or parsed["reply_to_domain"]):
            flag("executive_impersonation", "bec",
                 f"Executive-style sender name '{from_name}' from an unverified domain.", from_domain)
    if parsed["reply_to_domain"] and from_domain and parsed["reply_to_domain"] != from_domain:
        flag("reply_to_mismatch", "spoofing",
             f"Reply-To domain ({parsed['reply_to_domain']}) differs from sender domain ({from_domain}).",
             parsed["reply_to_addr"])
    auth = parsed["auth"]
    if "fail" in auth.values():
        failed = ", ".join(k.upper() for k, v in auth.items() if v == "fail")
        flag("auth_fail", "spoofing", f"Email authentication failed: {failed}.", str(auth))
    elif all(v == "none" for v in auth.values()):
        flag("auth_none", "spoofing", "No SPF, DKIM or DMARC result present in headers.", "")

    # --- Links / phishing ----------------------------------------------
    for link in parsed["links"]:
        host = _strip_www(_host(link["href"]))
        if not host:
            continue
        shown = _domain_in_text(link["text"])
        if shown and shown != host and not host.endswith("." + shown):
            flag("link_mismatch", "phishing",
                 f"Link text shows '{shown}' but actually goes to '{host}'.", link["href"])
        if host in SHORTENERS or _registrable(host) in SHORTENERS:
            flag("link_shortener", "phishing", f"Link uses a URL shortener ({host}), hiding its real destination.", link["href"])
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            flag("link_ip", "phishing", f"Link goes to a raw IP address ({host}) instead of a named site.", link["href"])
        if "xn--" in host:
            flag("link_lookalike", "phishing", f"Link domain uses punycode (xn--), a common lookalike trick.", link["href"])
        for brand in _brand_in(link["text"]):
            if not _is_official(host, brand):
                if _is_lookalike(host, brand):
                    flag("link_lookalike", "phishing",
                         f"Link domain '{host}' looks like {brand} but is not its official site.", link["href"])
                else:
                    flag("link_mismatch", "phishing",
                         f"Link mentions {brand} but goes to '{host}', not an official {brand} domain.", link["href"])
        if link["href"].lower().startswith("http:") and re.search(r"login|sign.?in|verify|account|password", link["href"], re.I):
            flag("link_http_login", "phishing", "Login-style link is served over plain http, not https.", link["href"])
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            flag("suspicious_tld", "phishing", f"Link uses a frequently abused top-level domain ({host}).", link["href"])

    # --- Language ---------------------------------------------------------
    if any(re.search(p, combined, re.I) for p in URGENCY):
        flag("urgency", "phishing", "Uses urgent/threatening language to pressure a quick click.", parsed["subject"])
    if any(re.search(p, combined, re.I) for p in CREDENTIAL):
        flag("credential_request", "phishing", "Asks you to enter or share a password, OTP or verification code.", "")

    # --- Malware ----------------------------------------------------------
    for att in parsed["attachments"]:
        ext = "." + att["filename"].rsplit(".", 1)[-1].lower() if "." in att["filename"] else ""
        if ext in RISKY_EXTS:
            flag("risky_attachment", "malware",
                 f"Has a risky attachment ({att['filename']}) that can run code or hide a fake login page.", att["sha256"][:16] + "…")

    scored = score_features(features)
    verdict = verdict_for(scored["score"])

    categories: dict[str, list[dict]] = {}
    for r in reasons:
        categories.setdefault(r["category"], []).append(r)

    recommendations = []
    if verdict == "HIGH":
        recommendations = ["Do NOT click any link, reply, or open attachments.",
                           "Block the sender and report the message as phishing in your mail client.",
                           "If you already clicked, change passwords from the official site/app, enable 2FA, and check account activity."]
    elif verdict == "SUSPICIOUS":
        recommendations = ["Treat with caution: verify via the official site/app, not via this email.",
                           "Do not enter credentials or codes from links in this message."]
    else:
        recommendations = ["No strong threat signals found — still stay alert to unexpected requests."]

    return {
        "score": scored["score"],
        "verdict": verdict,
        "do_not_open": verdict == "HIGH",
        "features": features,
        "contributions": scored["contributions"],
        "reasons": reasons,
        "categories": categories,
        "recommendations": recommendations,
    }

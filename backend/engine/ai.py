"""Explainable 'AI' scoring layer.

Honest labelling: this is NOT a trained neural network. It is a weighted
ensemble over interpretable features (the same idea as a logistic
regression with hand-set, documented weights), so every point of the
score can be traced to a feature and its evidence. That traceability is
what a forensic tool needs — a black-box verdict would not be.

An optional LLM verdict hook exists for teams that want a second opinion:
it is OFF by default, runs only when LLM_API_URL + LLM_API_KEY are set,
and its output is labelled as an LLM opinion, never as the verdict.
No email content is sent anywhere unless you explicitly enable it.
"""
from __future__ import annotations

import math
import os

# Feature -> weight. Weights are in logit units; score = sigmoid(sum) * 100.
# They were chosen so a single decisive signal (e.g. a deceptive link)
# cannot alone reach HIGH, but two independent signals can.
FEATURE_WEIGHTS = {
    "sender_brand_mismatch": 1.6,
    "sender_lookalike": 1.4,
    "reply_to_mismatch": 0.9,
    "auth_fail": 1.0,          # SPF/DKIM/DMARC fail
    "auth_none": 0.3,
    "link_mismatch": 1.8,
    "link_shortener": 0.8,
    "link_ip": 1.2,
    "link_lookalike": 1.2,
    "link_http_login": 0.5,
    "urgency": 0.7,
    "credential_request": 1.3,
    "risky_attachment": 1.2,
    "free_mail_support_pose": 0.7,
    "executive_impersonation": 1.0,
    "suspicious_tld": 0.4,
}

BIAS = -2.2  # Prior: most mail is legitimate, so the model starts at ~10/100.


def score_features(features: dict[str, float]) -> dict:
    """Return score 0-100 and per-feature contributions, sorted desc."""
    contributions = []
    total = BIAS
    for name, value in features.items():
        w = FEATURE_WEIGHTS.get(name, 0.0)
        contrib = w * value
        total += contrib
        if value:
            contributions.append({"feature": name, "weight": w, "value": value, "contribution": round(contrib, 3)})
    contributions.sort(key=lambda c: -c["contribution"])
    score = 100.0 / (1.0 + math.exp(-total)) if abs(total) < 50 else (100.0 if total > 0 else 0.0)
    return {"score": round(score, 1), "logit": round(total, 3), "contributions": contributions}


def verdict_for(score: float) -> str:
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "SUSPICIOUS"
    return "SAFE"


def llm_opinion_enabled() -> bool:
    return bool(os.environ.get("LLM_API_URL") and os.environ.get("LLM_API_KEY"))


def llm_opinion(_parsed: dict) -> dict:
    """Stub hook — intentionally not implemented in this build.

    Wiring a real LLM here means sending email content to a third party,
    which a forensic tool must never do silently. When a team enables it
    they should add: provider client, redaction of PII, a timeout, and
    labelling of the output as an opinion. Until then this returns a
    clear 'disabled' state instead of a fake AI verdict.
    """
    return {"enabled": False, "verdict": None, "note": "LLM opinion disabled. Set LLM_API_URL and LLM_API_KEY to enable, and wire a provider client."}

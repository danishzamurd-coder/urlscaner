
"""
holistic.py

AI-Based Phishing Website Detection System

Combines the machine learning prediction with WHOIS and DNS
information into one transparent holistic risk score.

This is an aggregation layer only. It does not modify the
Random Forest model, its features, or its training.

Design:
- Each available source contributes a risk value between 0 and 1.
- Unavailable sources are excluded from the calculation.
- Remaining source weights are automatically normalized.
- A suspected brand typosquat can escalate the risk score.
- The system never lowers risk through an override.
"""

BASE_WEIGHTS = {
    "ml": 0.75,
    "whois": 0.15,
    "dns": 0.10,
}


def _whois_risk(whois_info: dict):
    """Estimate risk using domain registration age."""

    if not whois_info or not whois_info.get("available"):
        return None

    age = whois_info.get("domain_age_days")

    if age is None:
        return None

    if age < 7:
        return 0.95
    if age < 30:
        return 0.80
    if age < 90:
        return 0.55
    if age < 365:
        return 0.30
    if age < 365 * 3:
        return 0.15

    return 0.05


def _dns_risk(dns_info: dict):
    """Estimate risk using DNS resolution availability."""

    if not dns_info or not dns_info.get("available"):
        return None

    return 0.10 if dns_info.get("resolves") else 0.65


def compute_holistic(
    ml_proba_phish: float,
    typosquat_suspected: bool,
    whois_info: dict,
    dns_info: dict,
):
    """
    Calculate a combined phishing risk score.

    ML is the primary source. WHOIS and DNS provide
    additional domain-level context.
    """

    sources = {
        "ml": ml_proba_phish,
        "whois": _whois_risk(whois_info),
        "dns": _dns_risk(dns_info),
    }

    available = {
        key: value
        for key, value in sources.items()
        if value is not None
    }

    total_weight = sum(
        BASE_WEIGHTS[key]
        for key in available
    )

    breakdown = []
    weighted_sum = 0.0

    for key, risk in sources.items():

        used = key in available

        weight = (
            BASE_WEIGHTS[key] / total_weight
            if used and total_weight > 0
            else 0.0
        )

        if used:
            weighted_sum += weight * risk

        breakdown.append({
            "source": key,
            "available": used,
            "risk": round(risk, 3) if used else None,
            "weight": round(weight, 3),
        })

    score = (
        weighted_sum
        if total_weight > 0
        else ml_proba_phish
    )

    overrides = []

    # Escalate risk for suspected brand typosquatting
    if typosquat_suspected:
        score = max(score, 0.90)

        overrides.append(
            "URL closely resembles a well-known brand name "
            "(suspected typosquat)"
        )

    score = max(0.0, min(1.0, score))

    label = "phishing" if score >= 0.5 else "legitimate"

    return {
        "score": round(score * 100, 2),
        "label": label,
        "confidence": round(
            (score if label == "phishing" else 1 - score) * 100,
            2,
        ),
        "breakdown": breakdown,
        "overrides": overrides,
        "sources_used": list(available.keys()),
    }

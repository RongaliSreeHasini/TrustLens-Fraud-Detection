"""Main TRUSTLENS URL risk assessment orchestration engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.analyzer.domain_intel import check_domain_age
from backend.analyzer.heuristics import run_heuristic_analysis
from backend.analyzer.ml_classifier import run_ml_classification
from backend.analyzer.network_checks import run_network_checks
from backend.analyzer.threat_intel import run_threat_intelligence
from backend.analyzer.url_validator import ParsedURL, validate_and_parse_url


CLASSIFICATION_META = {
    "GREEN": {
        "label": "No Major Warning Signs Detected",
        "badge": "LOW OBSERVED RISK",
    },
    "YELLOW": {
        "label": "Suspicious Indicators Found",
        "badge": "MODERATE / CAUTION",
    },
    "RED": {
        "label": "High-Risk Indicators Detected",
        "badge": "HIGH FRAUD RISK",
    },
}


def _build_security_indicators(
    parsed: ParsedURL,
    heuristics: dict[str, Any],
    network: dict[str, Any],
    domain_age: dict[str, Any],
    threat_intel: dict[str, Any],
    ml_result: dict[str, Any],
) -> list[dict[str, Any]]:
    """Build UI-ready security indicator cards that strictly separate verified vs unavailable checks."""
    # 1. URL Structure
    structure_findings = [
        f for f in heuristics["findings"] if f["category"] in ("structure", "malware", "redirect")
    ]
    if any(f["severity"] == "high" for f in structure_findings):
        structure_status = "danger"
        structure_value = f"{len(structure_findings)} structural risk(s) detected"
    elif structure_findings:
        structure_status = "warning"
        structure_value = f"{len(structure_findings)} minor/moderate pattern(s)"
    else:
        structure_status = "verified"
        structure_value = "No deceptive URL patterns detected"

    # 2. HTTPS & TLS
    https_info = network["https"]
    https_status = https_info["status"]
    if https_status == "verified":
        days_left = https_info.get("days_remaining")
        issuer = https_info.get("issuer") or "Verified CA"
        https_value = f"Valid TLS ({issuer})" + (
            f" • {days_left}d left" if days_left is not None else ""
        )
    elif https_status == "warning":
        https_value = (
            "Unencrypted HTTP"
            if https_info["scheme"] != "https"
            else "TLS Certificate Issue"
        )
    else:
        https_value = "Unavailable (Live TLS check did not complete)"

    # 3. Domain Age
    age_status = domain_age["status"]
    if age_status in ("verified", "warning", "danger"):
        age_value = f"{domain_age['age_days']} days ({domain_age['created_at']})"
    else:
        age_value = "Unavailable"

    # 4. URL Shortener
    if heuristics["is_shortener"]:
        shortener_status = "warning"
        shortener_value = f"Shortener detected ({parsed.registered_domain})"
    else:
        shortener_status = "verified"
        shortener_value = "Not a known URL shortener"

    # 5. Phishing Keywords & Brand Impersonation
    kw_findings = [
        f for f in heuristics["findings"] if f["category"] in ("keywords", "phishing")
    ]
    if heuristics["brand_impersonation_detected"] or any(
        f["severity"] == "high" for f in kw_findings
    ):
        kw_status = "danger"
        kw_value = "High-risk phishing or brand spoofing terms"
    elif kw_findings:
        kw_status = "warning"
        kw_value = f"{len(kw_findings)} suspicious term indicator(s)"
    else:
        kw_status = "verified"
        kw_value = "No high-risk phishing terms in hostname"

    # 6. Threat Intelligence APIs
    ti_status = threat_intel["overall_status"]
    if ti_status == "danger":
        ti_value = "Flagged by Threat Intelligence"
    elif ti_status == "warning":
        ti_value = "Suspicious Threat Feed Signal"
    elif ti_status == "verified":
        configured_count = sum(1 for p in threat_intel["providers"] if p.get("configured"))
        ti_value = f"Checked {configured_count} configured feed(s) — 0 hits"
    else:
        ti_value = "Unavailable (No live threat feed response)"

    # 7. AI Lexical Risk Signal
    ml_status = ml_result["status"]
    ml_value = f"{ml_result['confidence_pct']}% phishing-pattern similarity"

    return [
        {
            "key": "url_structure",
            "name": "URL Structure & Patterns",
            "status": structure_status,
            "value": structure_value,
            "detail": (
                f"Length: {heuristics['url_length']} chars, Subdomains: {heuristics['subdomain_count']}, "
                f"Domain entropy: {heuristics['hostname_entropy']}."
            ),
            "source": "Local Lexical Parser",
        },
        {
            "key": "https_tls",
            "name": "HTTPS & TLS Certificate",
            "status": https_status,
            "value": https_value,
            "detail": https_info["note"],
            "source": "Live TLS Handshake" if https_status == "verified" else "Scheme / Network Probe",
        },
        {
            "key": "domain_age",
            "name": "Domain Registration Age",
            "status": age_status,
            "value": age_value,
            "detail": domain_age["message"],
            "source": domain_age.get("source") or "Unavailable",
        },
        {
            "key": "url_shortener",
            "name": "URL Shortener Check",
            "status": shortener_status,
            "value": shortener_value,
            "detail": (
                "Shortened links conceal the real destination until expanded."
                if heuristics["is_shortener"]
                else f"Direct domain '{parsed.registered_domain}' is not on the URL shortener list."
            ),
            "source": "Local Shortener Registry",
        },
        {
            "key": "phishing_keywords",
            "name": "Keywords & Brand Spoofing",
            "status": kw_status,
            "value": kw_value,
            "detail": (
                f"Host keyword hits: {', '.join(heuristics['host_keyword_hits']) or 'None'}. "
                f"Path keyword hits: {', '.join(heuristics['path_keyword_hits']) or 'None'}."
            ),
            "source": "Rule & Brand Impersonation Engine",
        },
        {
            "key": "threat_intel",
            "name": "Threat Intelligence APIs",
            "status": ti_status,
            "value": ti_value,
            "detail": " | ".join(
                f"{p['provider']}: {p['message']}" for p in threat_intel["providers"]
            ),
            "source": "External Threat Feeds",
        },
        {
            "key": "ml_signal",
            "name": "AI Lexical Risk Signal",
            "status": ml_status,
            "value": ml_value,
            "detail": ml_result["note"],
            "source": ml_result["model_backend"],
        },
    ]


def _build_recommendations(
    classification: str,
    heuristics: dict[str, Any],
    network: dict[str, Any],
    domain_age: dict[str, Any],
    threat_intel: dict[str, Any],
) -> list[str]:
    recs: list[str] = []

    if classification == "RED":
        recs.append(
            "Do NOT enter passwords, OTP codes, banking details, or personal information on this page."
        )
        recs.append(
            "Close the link and navigate directly to the official organization website by typing its known address."
        )
    elif classification == "YELLOW":
        recs.append(
            "Pause before logging in or submitting sensitive data; independently verify the sender and domain."
        )
    else:
        recs.append(
            "No major automated warning signs were found, but still verify the exact domain spelling before signing in."
        )

    if heuristics["is_shortener"]:
        recs.append(
            "Because this is a shortened URL, preview or expand the final destination before clicking."
        )
    if heuristics["brand_impersonation_detected"]:
        recs.append(
            "The URL resembles or references a major brand on an unofficial domain — treat it as suspected phishing."
        )
    if network["https"]["scheme"] != "https" or network["https"]["status"] == "warning":
        recs.append(
            "Avoid transmitting credentials or payment information over unencrypted HTTP or untrusted TLS connections."
        )
    if domain_age["status"] == "unavailable" or threat_intel["overall_status"] == "unavailable":
        recs.append(
            "Some external checks (domain age or threat intelligence feeds) were unavailable; do not treat this result as a guarantee of safety."
        )
    if domain_age.get("age_days") is not None and domain_age["age_days"] < 90:
        recs.append(
            "This domain was registered recently; exercise heightened skepticism toward unsolicited promotions or login prompts."
        )

    return recs


def analyze_url(
    raw_url: str,
    *,
    enable_live_network: bool = True,
    request_timeout: float = 5.0,
    virustotal_api_key: str = "",
    google_safe_browsing_api_key: str = "",
) -> dict[str, Any]:
    """Perform end-to-end fraud & phishing analysis for a submitted URL."""
    parsed = validate_and_parse_url(raw_url)

    heuristics = run_heuristic_analysis(parsed)
    network = run_network_checks(
        parsed, enable_live=enable_live_network, timeout=request_timeout
    )
    domain_age = check_domain_age(
        parsed, enable_live=enable_live_network, timeout=request_timeout
    )
    threat_intel = run_threat_intelligence(
        parsed,
        virustotal_api_key=virustotal_api_key,
        google_safe_browsing_api_key=google_safe_browsing_api_key,
        enable_live=enable_live_network,
        timeout=request_timeout,
    )
    ml_result = run_ml_classification(parsed)

    # Combine all verified findings
    all_findings = (
        heuristics["findings"]
        + network["findings"]
        + domain_age["findings"]
        + threat_intel["findings"]
    )

    severity_rank = {"high": 0, "medium": 1, "low": 2}
    all_findings.sort(key=lambda item: (severity_rank.get(item["severity"], 3), -item["points"]))

    raw_score = sum(item["points"] for item in all_findings) + ml_result["ml_points"]

    # Enforce floors for confirmed critical threats so dangerous URLs cannot be under-scored.
    if threat_intel["overall_status"] == "danger":
        raw_score = max(raw_score, 78)
    if heuristics["brand_impersonation_detected"] and heuristics["host_keyword_hits"]:
        raw_score = max(raw_score, 62)

    risk_score = max(0, min(100, int(round(raw_score))))

    if risk_score >= 60:
        classification = "RED"
    elif risk_score >= 25:
        classification = "YELLOW"
    else:
        classification = "GREEN"

    meta = CLASSIFICATION_META[classification]
    indicators = _build_security_indicators(
        parsed, heuristics, network, domain_age, threat_intel, ml_result
    )

    unavailable_names = [ind["name"] for ind in indicators if ind["status"] == "unavailable"]
    verified_names = [ind["name"] for ind in indicators if ind["status"] == "verified"]

    if classification == "RED":
        summary = (
            f"High-risk indicators detected ({len(all_findings)} warning sign(s), "
            f"risk score {risk_score}/100). This URL exhibits strong signs of phishing, spoofing, or malicious intent."
        )
    elif classification == "YELLOW":
        summary = (
            f"Suspicious indicators found ({len(all_findings)} warning sign(s), "
            f"risk score {risk_score}/100). Verify the destination independently before trusting this link."
        )
    else:
        summary = (
            f"No major warning signs detected across completed checks (risk score {risk_score}/100). "
            "However, limited automated checks cannot prove a site is completely safe."
        )

    coverage_note = (
        f"Verified signals: {len(verified_names)}/{len(indicators)} modules. "
        + (
            f"Unavailable checks: {', '.join(unavailable_names)}."
            if unavailable_names
            else "All configured modules returned live responses."
        )
    )

    safety_disclaimer = (
        "TRUSTLENS never assumes a website is safe just because it uses HTTPS, and never fabricates "
        "unavailable domain age or threat intelligence data. Always verify sensitive links out-of-band."
    )

    recommendations = _build_recommendations(
        classification, heuristics, network, domain_age, threat_intel
    )

    return {
        "submitted_url": parsed.submitted_url,
        "normalized_url": parsed.normalized_url,
        "domain": parsed.registered_domain or parsed.hostname,
        "hostname": parsed.hostname,
        "scheme": parsed.scheme,
        "risk_score": risk_score,
        "classification": classification,
        "classification_label": meta["label"],
        "classification_badge": meta["badge"],
        "security_indicators": indicators,
        "warning_signs": all_findings,
        "threat_intelligence": threat_intel["providers"],
        "domain_intelligence": {
            "status": domain_age["status"],
            "created_at": domain_age.get("created_at"),
            "age_days": domain_age.get("age_days"),
            "source": domain_age.get("source"),
            "message": domain_age["message"],
        },
        "ml_assessment": ml_result,
        "coverage": {
            "total_indicators": len(indicators),
            "verified_count": sum(1 for i in indicators if i["status"] == "verified"),
            "warning_count": sum(1 for i in indicators if i["status"] == "warning"),
            "danger_count": sum(1 for i in indicators if i["status"] == "danger"),
            "unavailable_count": len(unavailable_names),
            "unavailable_modules": unavailable_names,
        },
        "explanation": {
            "summary": summary,
            "coverage_note": coverage_note,
            "safety_disclaimer": safety_disclaimer,
            "score_breakdown": {
                "heuristic_and_network_points": sum(item["points"] for item in all_findings),
                "ml_lexical_points": ml_result["ml_points"],
                "final_risk_score": risk_score,
            },
        },
        "recommendations": recommendations,
        "analyzed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

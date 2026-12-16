"""Automated test suite for TRUSTLENS URL validation, detection rules, API, and SQLite persistence."""

from __future__ import annotations

import pytest

from backend.analyzer import URLValidationError, analyze_url, validate_and_parse_url
from backend.app import create_app


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_trustlens.db"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(db_file),
            "ENABLE_LIVE_NETWORK_CHECKS": False,
            "VIRUSTOTAL_API_KEY": "",
            "GOOGLE_SAFE_BROWSING_API_KEY": "",
        }
    )
    with app.test_client() as test_client:
        yield test_client


def test_url_validation_rejects_dangerous_and_malformed_inputs():
    for bad_input in ("", "   ", "javascript:alert(1)", "file:///etc/passwd", "not_a_domain"):
        with pytest.raises(URLValidationError):
            validate_and_parse_url(bad_input)


def test_https_does_not_prevent_red_phishing_classification():
    result = analyze_url(
        "https://paypal-verify-account-login.xyz/auth/confirm",
        enable_live_network=False,
    )
    assert result["scheme"] == "https"
    assert result["classification"] == "RED"
    assert result["risk_score"] >= 60
    assert any("PayPal" in w["title"] for w in result["warning_signs"])


def test_unavailable_intelligence_is_never_invented():
    result = analyze_url(
        "https://developer.mozilla.org/en-US/docs/Web/Security",
        enable_live_network=False,
    )
    assert result["domain_intelligence"]["status"] == "unavailable"
    assert result["domain_intelligence"]["age_days"] is None
    assert result["domain_intelligence"]["created_at"] is None
    assert all(p["status"] == "unavailable" for p in result["threat_intelligence"])
    assert result["coverage"]["unavailable_count"] >= 2


def test_green_classification_never_claims_completely_safe():
    result = analyze_url(
        "https://developer.mozilla.org/en-US/docs/Web/Security",
        enable_live_network=False,
    )
    assert result["classification"] == "GREEN"
    assert result["classification_label"] == "No Major Warning Signs Detected"
    assert "completely safe" in result["explanation"]["summary"].lower()


def test_url_shortener_flagged_as_suspicious():
    result = analyze_url("https://bit.ly/3xClaimOffer", enable_live_network=False)
    assert result["classification"] in ("YELLOW", "RED")
    assert result["risk_score"] >= 25
    assert any(w["id"] == "url_shortener" for w in result["warning_signs"])


def test_pages_and_api_crud_flow(client):
    assert client.get("/").status_code == 200
    assert client.get("/about").status_code == 200
    assert client.get("/contact").status_code == 200
    assert client.get("/api/health").status_code == 200

    # Invalid URL returns 400
    bad_resp = client.post("/api/analyze", json={"url": "javascript:alert(1)"})
    assert bad_resp.status_code == 400

    # Valid URL analysis persists to SQLite history
    analyze_resp = client.post(
        "/api/analyze",
        json={"url": "http://198.51.100.42/secure/banking/login"},
    )
    assert analyze_resp.status_code == 200
    payload = analyze_resp.get_json()
    assert payload["classification"] == "RED"
    history_id = payload["history_id"]

    # List history
    hist_resp = client.get("/api/history")
    assert hist_resp.status_code == 200
    items = hist_resp.get_json()["items"]
    assert len(items) == 1
    assert items[0]["id"] == history_id

    # Fetch single saved record
    detail_resp = client.get(f"/api/history/{history_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.get_json()["risk_score"] == payload["risk_score"]

    # Delete record
    del_resp = client.delete(f"/api/history/{history_id}")
    assert del_resp.status_code == 200
    assert client.get("/api/history").get_json()["items"] == []


def test_contact_form_validation_and_persistence(client):
    bad_resp = client.post(
        "/api/contact",
        json={"name": "A", "email": "bad-email", "subject": "Hi", "message": "short"},
    )
    assert bad_resp.status_code == 400

    ok_resp = client.post(
        "/api/contact",
        json={
            "name": "Alex Morgan",
            "email": "alex@example.com",
            "category": "Report Phishing URL",
            "subject": "Suspicious PayPal link",
            "message": "Received an SMS linking to paypal-verify-account-login.xyz.",
        },
    )
    assert ok_resp.status_code == 201
    assert ok_resp.get_json()["submitted"] is True

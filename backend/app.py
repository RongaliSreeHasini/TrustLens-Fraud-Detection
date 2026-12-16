"""Flask application factory, web page routes, and REST API for TRUSTLENS."""

from __future__ import annotations

import re
from typing import Any

from flask import Flask, jsonify, render_template, request

from backend.analyzer import URLValidationError, analyze_url
from backend.config import STATIC_DIR, TEMPLATE_DIR, Config
from database import (
    clear_history,
    delete_history_entry,
    get_analysis_by_id,
    get_history,
    init_db,
    save_analysis,
    save_contact_message,
)


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ALLOWED_CONTACT_CATEGORIES = {
    "General Inquiry",
    "Report Phishing URL",
    "False Positive Review",
    "API / Partnership",
    "Bug Report",
}


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the TRUSTLENS Flask application."""
    app = Flask(
        __name__,
        template_folder=str(TEMPLATE_DIR),
        static_folder=str(STATIC_DIR),
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    init_db(app.config["DATABASE_PATH"])

    # ------------------------------------------------------------------
    # Frontend Page Routes
    # ------------------------------------------------------------------
    @app.get("/")
    def home_page() -> str:
        return render_template("index.html", active_page="home")

    @app.get("/about")
    def about_page() -> str:
        return render_template("about.html", active_page="about")

    @app.get("/contact")
    def contact_page() -> str:
        return render_template("contact.html", active_page="contact")

    # ------------------------------------------------------------------
    # REST API Routes
    # ------------------------------------------------------------------
    @app.get("/api/health")
    def api_health():
        return jsonify(
            {
                "status": "ok",
                "service": "TRUSTLENS",
                "live_network_checks": bool(app.config["ENABLE_LIVE_NETWORK_CHECKS"]),
                "threat_intel_configured": {
                    "virustotal": bool(app.config.get("VIRUSTOTAL_API_KEY")),
                    "google_safe_browsing": bool(app.config.get("GOOGLE_SAFE_BROWSING_API_KEY")),
                },
            }
        )

    @app.post("/api/analyze")
    def api_analyze():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON request body."}), 400

        raw_url = payload.get("url", "")
        try:
            result = analyze_url(
                raw_url,
                enable_live_network=bool(app.config["ENABLE_LIVE_NETWORK_CHECKS"]),
                request_timeout=float(app.config["REQUEST_TIMEOUT_SECONDS"]),
                virustotal_api_key=str(app.config.get("VIRUSTOTAL_API_KEY", "")),
                google_safe_browsing_api_key=str(
                    app.config.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
                ),
            )
        except URLValidationError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            app.logger.exception("Unexpected error during URL analysis: %s", exc)
            return (
                jsonify(
                    {
                        "error": "An internal error occurred while analyzing this URL. Please try again."
                    }
                ),
                500,
            )

        history_id = save_analysis(app.config["DATABASE_PATH"], result)
        result["history_id"] = history_id
        return jsonify(result), 200

    @app.get("/api/history")
    def api_get_history():
        limit_raw = request.args.get("limit", "50")
        try:
            limit = int(limit_raw)
        except ValueError:
            limit = 50
        items = get_history(app.config["DATABASE_PATH"], limit=limit)
        return jsonify({"items": items, "count": len(items)}), 200

    @app.get("/api/history/<int:entry_id>")
    def api_get_history_detail(entry_id: int):
        item = get_analysis_by_id(app.config["DATABASE_PATH"], entry_id)
        if item is None:
            return jsonify({"error": "Analysis record not found."}), 404
        return jsonify(item), 200

    @app.delete("/api/history/<int:entry_id>")
    def api_delete_history_entry(entry_id: int):
        deleted = delete_history_entry(app.config["DATABASE_PATH"], entry_id)
        if not deleted:
            return jsonify({"error": "Analysis record not found."}), 404
        return jsonify({"deleted": True, "id": entry_id}), 200

    @app.delete("/api/history")
    def api_clear_history():
        deleted_count = clear_history(app.config["DATABASE_PATH"])
        return jsonify({"deleted": True, "deleted_count": deleted_count}), 200

    @app.post("/api/contact")
    def api_contact():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON request body."}), 400

        name = str(payload.get("name", "")).strip()
        email = str(payload.get("email", "")).strip()
        subject = str(payload.get("subject", "")).strip()
        category = str(payload.get("category", "General Inquiry")).strip()
        message = str(payload.get("message", "")).strip()

        if len(name) < 2 or len(name) > 100:
            return jsonify({"error": "Please enter your name (2–100 characters)."}), 400
        if not _EMAIL_RE.match(email) or len(email) > 150:
            return jsonify({"error": "Please enter a valid email address."}), 400
        if len(subject) < 3 or len(subject) > 150:
            return jsonify({"error": "Please enter a subject (3–150 characters)."}), 400
        if category not in _ALLOWED_CONTACT_CATEGORIES:
            category = "General Inquiry"
        if len(message) < 10 or len(message) > 3000:
            return jsonify({"error": "Please enter a message (10–3000 characters)."}), 400

        msg_id = save_contact_message(
            app.config["DATABASE_PATH"],
            name=name,
            email=email,
            subject=subject,
            category=category,
            message=message,
        )
        return (
            jsonify(
                {
                    "submitted": True,
                    "id": msg_id,
                    "message": "Thank you! Your message has been securely recorded by the TRUSTLENS team.",
                }
            ),
            201,
        )

    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        return render_template("index.html", active_page="home"), 404

    @app.errorhandler(405)
    def handle_405(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405
        return err

    return app

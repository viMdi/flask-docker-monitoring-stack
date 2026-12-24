from flask import Blueprint, render_template

legal_bp = Blueprint("legal", __name__)


TERMS_VERSION = "1.0-2026-12-23"
LEGAL_UPDATED = "23.12.2026"


@legal_bp.route("/offer", methods=["GET"])
def offer():
    return render_template(
        "offer.html",
        terms_version=TERMS_VERSION,
        legal_updated=LEGAL_UPDATED,
    )


@legal_bp.route("/privacy", methods=["GET"])
def privacy():
    return render_template(
        "privacy.html",
        terms_version=TERMS_VERSION,
        legal_updated=LEGAL_UPDATED,
    )

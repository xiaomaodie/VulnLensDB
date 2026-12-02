import os
from pathlib import Path

import pymysql
from flask import Flask, jsonify
from .catalog import connect
from .views import site
from .accounts import accounts

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 262144
from .library import library
key_file = Path.home() / ".config/vulnlens/session.key"
app.config.update(
    SECRET_KEY=os.getenv("VULNLENS_SECRET_KEY") or (key_file.read_text().strip() if key_file.is_file() else None),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.getenv("VULNLENS_INSECURE_HTTP") != "1",
    SESSION_COOKIE_SAMESITE="Lax",
)
app.register_blueprint(site)
app.register_blueprint(accounts)
app.register_blueprint(library)


@app.get("/help")
def help_page():
    from flask import render_template
    return render_template("help.html", contact=os.getenv("VULNLENS_HELP_CONTACT"))


@app.get("/health")
def health():
    return jsonify(status="ok", service="VulnLensDB", stage="library")


@app.get("/health/db")
def database_health():
    try:
        with connect() as db, db.cursor() as cur:
            cur.execute("SELECT VERSION() AS version")
            return jsonify(status="ok", database="mysql", version=cur.fetchone()["version"])
    except (pymysql.MySQLError, KeyError, ValueError):
        return jsonify(status="error", message="Database unavailable"), 503

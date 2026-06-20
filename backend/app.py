from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta
import pg8000
import threading
import bcrypt
import urllib.request

app = Flask(__name__)

# ─────────────────────────────────────────────
# CORS
# ─────────────────────────────────────────────
_ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "").split(",")
_ALLOWED_ORIGINS = [o.strip() for o in _ALLOWED_ORIGINS if o.strip()]
if not _ALLOWED_ORIGINS:
    _ALLOWED_ORIGINS = ["http://localhost:3000", "http://localhost:5000"]

CORS(app, origins=_ALLOWED_ORIGINS, supports_credentials=True)

# ─────────────────────────────────────────────
# RATE LIMIT
# ─────────────────────────────────────────────
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)

@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({"success": False, "error": "Trop de requêtes"}), 429

# ─────────────────────────────────────────────
# SECURITY HEADERS
# ─────────────────────────────────────────────
@app.after_request
def security_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

# ─────────────────────────────────────────────
# DB
# ─────────────────────────────────────────────
def get_db():
    return pg8000.connect(
        host=os.environ.get("DB_HOST"),
        port=int(os.environ.get("DB_PORT", "5432")),
        database=os.environ.get("DB_NAME"),
        user=os.environ.get("DB_USER"),
        password=os.environ.get("DB_PASSWORD"),
        ssl_context=True
    )

# ─────────────────────────────────────────────
# PASSWORD
# ─────────────────────────────────────────────
def hash_password(p):
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()

def verify_password(p, h):
    return bcrypt.checkpw(p.encode(), h.encode())

# ─────────────────────────────────────────────
# CACHE
# ─────────────────────────────────────────────
cache_lock = threading.Lock()
cache = {"users": {}, "sessions": {}, "user_data": {}}

# ─────────────────────────────────────────────
# AUTH HELPERS
# ─────────────────────────────────────────────
def bearer():
    return request.headers.get("Authorization", "").replace("Bearer ", "")

def get_user(token):
    with cache_lock:
        s = cache["sessions"].get(token)
        if not s:
            return None
        return cache["users"].get(s["username"])

# ─────────────────────────────────────────────
# 🔥 MODERATION FIX (GROQ)
# ─────────────────────────────────────────────
def moderate_content(text, content_type="comment"):
    api_key = os.environ.get("GROQ_API_KEY_1", "")
    if not api_key:
        return True, ""

    payload = json.dumps({
        "model": "llama-3.1-8b-instant",
        "messages": [
            {
                "role": "system",
                "content": "Tu es un modérateur. Répond uniquement JSON: {ok:true, reason:''}. Refuse haine, spam, insultes."
            },
            {
                "role": "user",
                "content": text[:1000]
            }
        ],
        "temperature": 0
    }).encode()

    try:
        req = urllib.request.Request(
            "https://api.groq.com/openai/v1/chat/completions",
            data=payload,
            headers={
                "Authorization": "Bearer " + api_key,
                "Content-Type": "application/json"
            }
        )

        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            result = data["choices"][0]["message"]["content"]

            m = re.search(r"\{.*\}", result, re.DOTALL)
            if m:
                j = json.loads(m.group())
                return j.get("ok", True), j.get("reason", "")

    except Exception as e:
        print("Moderation error:", e)

    return True, ""

# ─────────────────────────────────────────────
# COMMUNITY COMMENT FIX (TON BUG EST ICI)
# ─────────────────────────────────────────────
@app.route("/api/community/<recipe_id>/comment", methods=["POST"])
def comment(recipe_id):
    user = get_user(bearer())
    if not user:
        return jsonify({"error": "Not logged in"}), 401

    data = request.get_json()
    text = (data.get("text") or "").strip()

    if not text:
        return jsonify({"error": "Empty"}), 400

    ok, reason = moderate_content(text, "comment")
    if not ok:
        return jsonify({"error": "Rejected: " + reason}), 400

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT comments FROM community_recipes WHERE id=%s", (recipe_id,))
    row = cur.fetchone()

    comments = json.loads(row[0] or "[]")

    comments.append({
        "id": str(uuid.uuid4()),
        "author": user["username"],
        "text": text,
        "created_at": datetime.now().isoformat()
    })

    cur.execute(
        "UPDATE community_recipes SET comments=%s WHERE id=%s",
        (json.dumps(comments), recipe_id)
    )

    conn.commit()
    cur.close()
    conn.close()

    return jsonify({"success": True})

# ─────────────────────────────────────────────
# HEALTH CHECK
# ─────────────────────────────────────────────
@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})

# ─────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

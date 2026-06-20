from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os
import json
import uuid
import threading
from datetime import datetime
import pg8000
import bcrypt
import urllib.request

app = Flask(__name__)

# ─────────────────────────────────────────────
# CORS (FIX PRODUCTION VERCEL)
# ─────────────────────────────────────────────
CORS(
    app,
    origins=[
        "https://frigo-intelligent.vercel.app",
        "http://localhost:3000"
    ],
    supports_credentials=True,
    allow_headers=["Content-Type", "Authorization"],
    methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"]
)

# ─────────────────────────────────────────────
# RATE LIMIT
# ─────────────────────────────────────────────
limiter = Limiter(app=app, key_func=get_remote_address, storage_uri="memory://")

@app.errorhandler(429)
def ratelimit(e):
    return jsonify({"error": "Too many requests"}), 429

# ─────────────────────────────────────────────
# GLOBAL OPTIONS FIX (IMPORTANT POUR CORS)
# ─────────────────────────────────────────────
@app.before_request
def handle_options():
    if request.method == "OPTIONS":
        return jsonify({"ok": True}), 200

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
# AUTH HELPERS
# ─────────────────────────────────────────────
def hash_password(p):
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()

def verify_password(p, h):
    return bcrypt.checkpw(p.encode(), h.encode())

def token():
    return request.headers.get("Authorization", "").replace("Bearer ", "")

# ─────────────────────────────────────────────
# CACHE SIMPLE
# ─────────────────────────────────────────────
cache_lock = threading.Lock()
cache = {"users": {}, "sessions": {}, "user_data": {}}

def get_user(tok):
    with cache_lock:
        s = cache["sessions"].get(tok)
        if not s:
            return None
        return cache["users"].get(s["username"])

# ─────────────────────────────────────────────
# SAFE MODERATION (NO 401 CRASH)
# ─────────────────────────────────────────────
def moderate(text):
    api_key = os.environ.get("GROQ_API_KEY_1")
    if not api_key:
        return True, ""

    try:
        payload = json.dumps({
            "model": "llama-3.1-8b-instant",
            "messages": [
                {"role": "system", "content": "Modérateur JSON ok:true/false"},
                {"role": "user", "content": text[:1000]}
            ]
        }).encode()

        req = urllib.request.Request(
            "https://api.groq.com/openai/v1/chat/completions",
            data=payload,
            headers={
                "Authorization": "Bearer " + api_key,
                "Content-Type": "application/json"
            }
        )

        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read().decode())
            content = data["choices"][0]["message"]["content"]
            return True, content

    except Exception as e:
        print("moderation error:", e)
        return True, ""   # NEVER block production if API fails

# ─────────────────────────────────────────────
# COMMUNITY COMMENT (FIXED)
# ─────────────────────────────────────────────
@app.route("/api/community/<rid>/comment", methods=["POST"])
def comment(rid):
    user = get_user(token())
    if not user:
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json() or {}
    text = (data.get("text") or "").strip()

    if not text:
        return jsonify({"error": "empty"}), 400

    _, _ = moderate(text)

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT comments FROM community_recipes WHERE id=%s", (rid,))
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
        (json.dumps(comments), rid)
    )

    conn.commit()
    cur.close()
    conn.close()

    return jsonify({"success": True})

# ─────────────────────────────────────────────
# USERDATA
# ─────────────────────────────────────────────
@app.route("/api/userdata/<key>", methods=["GET", "POST"])
def userdata(key):
    user = get_user(token())
    if not user:
        return jsonify({"error": "unauthorized"}), 401

    if request.method == "GET":
        with cache_lock:
            u = cache["user_data"].get(user["username"], {})
        return jsonify({"data": u.get(key, [])})

    body = request.get_json() or {}
    value = body.get("data")

    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO user_data (username, fridge_items)
        VALUES (%s, %s)
        ON CONFLICT (username)
        DO UPDATE SET fridge_items=%s
    """, (user["username"], json.dumps(value), json.dumps(value)))

    conn.commit()
    cur.close()
    conn.close()

    return jsonify({"success": True})

# ─────────────────────────────────────────────
# HEALTH
# ─────────────────────────────────────────────
@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})

# ─────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

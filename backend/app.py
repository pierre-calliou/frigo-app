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

app = Flask(__name__)

# ─────────────────────────────────────────────
# CORS — restreint aux origines autorisées
# ─────────────────────────────────────────────
_ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "").split(",")
_ALLOWED_ORIGINS = [o.strip() for o in _ALLOWED_ORIGINS if o.strip()]

if not _ALLOWED_ORIGINS:
    _ALLOWED_ORIGINS = ["http://localhost:3000", "http://localhost:5000"]

CORS(app, origins=_ALLOWED_ORIGINS, supports_credentials=True)

# ─────────────────────────────────────────────
# RATE LIMITING
# ─────────────────────────────────────────────
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)

@app.errorhandler(429)
def _ratelimit_handler(e):
    return jsonify({"success": False, "error": "Trop de tentatives, réessayez dans une minute."}), 429


# ─────────────────────────────────────────────
# SECURITY HEADERS
# ─────────────────────────────────────────────
@app.after_request
def _security_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    return resp


# ─────────────────────────────────────────────
# ANTI PATH TRAVERSAL
# ─────────────────────────────────────────────
@app.before_request
def _block_path_traversal():
    raw = (
        request.environ.get("RAW_URI")
        or request.environ.get("REQUEST_URI")
        or request.full_path
        or request.path
        or ""
    )
    lowered = raw.lower()

    if ".." in raw or "%2e%2e" in lowered or "%2e." in lowered or ".%2e" in lowered:
        return jsonify({"success": False, "error": "Chemin invalide"}), 400


# ─────────────────────────────────────────────
# DATABASE
# ─────────────────────────────────────────────
def get_db():
    db_host = os.environ.get("DB_HOST", "aws-1-eu-west-1.pooler.supabase.com")
    db_port = int(os.environ.get("DB_PORT", "6543"))
    db_name = os.environ.get("DB_NAME", "postgres")
    db_user = os.environ.get("DB_USER", "")
    db_password = os.environ.get("DB_PASSWORD", "")

    if not db_user or not db_password:
        raise RuntimeError("DB_USER et DB_PASSWORD doivent être définis")

    return pg8000.connect(
        host=db_host,
        port=db_port,
        database=db_name,
        user=db_user,
        password=db_password,
        ssl_context=True
    )


def dict_row(cur, row):
    if row is None:
        return None
    cols = [d[0] for d in cur.description]
    return dict(zip(cols, row))


def dict_rows(cur, rows):
    if not rows:
        return []
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, row)) for row in rows]


# ─────────────────────────────────────────────
# CACHE
# ─────────────────────────────────────────────
CACHE_FILE = "cache.json"
cache_lock = threading.Lock()

EMPTY_CACHE = {
    "users": {},
    "sessions": {},
    "user_data": {}
}


def load_cache():
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return json.loads(json.dumps(EMPTY_CACHE))


def save_cache(c):
    with open(CACHE_FILE, "w") as f:
        json.dump(c, f)


cache = load_cache()


def supabase_write(fn):
    threading.Thread(target=fn, daemon=True).start()


def db_write(statements, retries=1):
    last_err = None

    for attempt in range(retries + 1):
        conn = None
        try:
            conn = get_db()
            cur = conn.cursor()

            for sql, params in statements:
                cur.execute(sql, params)

            conn.commit()
            cur.close()
            conn.close()
            return True

        except Exception as e:
            last_err = e
            if conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
                try:
                    conn.close()
                except Exception:
                    pass

            print(f"DB write error: {e}")

    raise last_err


# ─────────────────────────────────────────────
# INIT DB
# ─────────────────────────────────────────────
def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            name TEXT,
            password_hash TEXT NOT NULL,
            created_at TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            created_at TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS user_data (
            username TEXT PRIMARY KEY,
            fridge_items TEXT DEFAULT '[]',
            shopping_list TEXT DEFAULT '[]',
            recipes TEXT DEFAULT '[]',
            settings TEXT DEFAULT '{}'
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS community_recipes (
            id TEXT PRIMARY KEY,
            author TEXT NOT NULL,
            author_name TEXT NOT NULL,
            recipe TEXT NOT NULL,
            likes TEXT DEFAULT '[]',
            comments TEXT DEFAULT '[]',
            created_at TEXT
        )
    """)

    conn.commit()

    global cache
    with cache_lock:
        cache = json.loads(json.dumps(EMPTY_CACHE))

    cur.execute("SELECT * FROM users")
    for row in dict_rows(cur, cur.fetchall()):
        cache["users"][row["username"]] = row

    cur.execute("SELECT * FROM sessions")
    for row in dict_rows(cur, cur.fetchall()):
        cache["sessions"][row["token"]] = {
            "username": row["username"],
            "created_at": row.get("created_at")
        }

    cur.execute("SELECT * FROM user_data")
    for row in dict_rows(cur, cur.fetchall()):
        cache["user_data"][row["username"]] = {
            "fridge_items": json.loads(row["fridge_items"] or "[]"),
            "shopping_list": json.loads(row["shopping_list"] or "[]"),
            "recipes": json.loads(row["recipes"] or "[]"),
            "settings": json.loads(row["settings"] or "{}"),
        }

    save_cache(cache)
    cur.close()
    conn.close()


try:
    init_db()
except Exception as e:
    print("DB init error:", e)


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), password_hash.encode())
    except Exception:
        return False


TOKEN_TTL = timedelta(days=30)
_BARCODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _bearer_token():
    return request.headers.get("Authorization", "").replace("Bearer ", "").strip()


def _session_username(entry):
    if isinstance(entry, dict):
        return entry.get("username")
    return entry


def _session_expired(entry):
    if not isinstance(entry, dict):
        return False
    created = entry.get("created_at")
    if not created:
        return False
    try:
        return datetime.now() - datetime.fromisoformat(created) > TOKEN_TTL
    except Exception:
        return False


def get_user_by_token(token):
    if not token:
        return None

    with cache_lock:
        entry = cache["sessions"].get(token)
        if not entry:
            return None

        if _session_expired(entry):
            cache["sessions"].pop(token, None)
            save_cache(cache)
            return None

        username = _session_username(entry)
        return cache["users"].get(username)


# ─────────────────────────────────────────────
# AUTH ROUTES
# ─────────────────────────────────────────────
@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False}), 400

    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    name = (data.get("name") or "").strip()

    if not username or not password:
        return jsonify({"success": False}), 400

    user_id = str(uuid.uuid4())
    token = str(uuid.uuid4())
    now = datetime.now().isoformat()
    pw_hash = hash_password(password)

    try:
        db_write([
            ("INSERT INTO users VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
             (user_id, username, name, pw_hash, now)),
        ])
    except Exception:
        return jsonify({"success": False}), 503

    return jsonify({"success": True, "token": token})


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False}), 400

    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""

    with cache_lock:
        user = cache["users"].get(username)
        if not user or not verify_password(password, user["password_hash"]):
            return jsonify({"success": False}), 401

    token = str(uuid.uuid4())
    now = datetime.now().isoformat()

    cache["sessions"][token] = {"username": username, "created_at": now}
    save_cache(cache)

    return jsonify({"success": True, "token": token})


# ─────────────────────────────────────────────
# HEALTH
# ─────────────────────────────────────────────
@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)

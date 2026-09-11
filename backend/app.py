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
#  CORS — restreint aux origines autorisées
# ─────────────────────────────────────────────
_ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "").split(",")
_ALLOWED_ORIGINS = [o.strip() for o in _ALLOWED_ORIGINS if o.strip()]
if not _ALLOWED_ORIGINS:
    # Fallback développement local uniquement
    _ALLOWED_ORIGINS = ["http://localhost:3000", "http://localhost:5000"]
CORS(app, origins=_ALLOWED_ORIGINS, supports_credentials=True)

# ─────────────────────────────────────────────
#  RATE LIMITING — protège les endpoints sensibles du brute force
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
#  HEADERS DE SÉCURITÉ (appliqués à toutes les réponses)
# ─────────────────────────────────────────────
@app.after_request
def _security_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # L'API ne renvoie que du JSON : politique stricte par défaut.
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    return resp

# ─────────────────────────────────────────────
#  ANTI PATH-TRAVERSAL — rejette les ../ bruts dans l'URL
# ─────────────────────────────────────────────
@app.before_request
def _block_path_traversal():
    raw = (request.environ.get("RAW_URI")
           or request.environ.get("REQUEST_URI")
           or request.full_path
           or request.path
           or "")
    lowered = raw.lower()
    if ".." in raw or "%2e%2e" in lowered or "%2e." in lowered or ".%2e" in lowered:
        return jsonify({"success": False, "error": "Chemin invalide"}), 400

# ─────────────────────────────────────────────
#  CONNEXION SUPABASE — credentials via variables d'environnement
# ─────────────────────────────────────────────

def get_db():
    db_host = os.environ.get("DB_HOST", "aws-1-eu-west-1.pooler.supabase.com")
    db_port = int(os.environ.get("DB_PORT", "6543"))
    db_name = os.environ.get("DB_NAME", "postgres")
    db_user = os.environ.get("DB_USER", "")
    db_password = os.environ.get("DB_PASSWORD", "")
    if not db_user or not db_password:
        raise RuntimeError("DB_USER et DB_PASSWORD doivent être définis en variables d'environnement")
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
#  CACHE LOCAL
# ─────────────────────────────────────────────

CACHE_FILE = "cache.json"
cache_lock = threading.Lock()
EMPTY_CACHE = {"users": {}, "sessions": {}, "user_data": {}}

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
    # Écriture asynchrone "best-effort" — réservée aux opérations NON critiques
    # (ex: nettoyage d'un token déjà expiré). Les écritures importantes passent par db_write().
    threading.Thread(target=fn, daemon=True).start()

def db_write(statements, retries=1):
    """Exécute une liste de (sql, params) dans UNE transaction, de façon SYNCHRONE.
    Supabase/Postgres est la source de vérité : on ne met le cache à jour qu'après un commit réussi.
    Retourne True si le commit réussit, sinon lève l'exception (après `retries` tentatives)."""
    last_err = None
    for attempt in range(retries + 1):
        conn = None
        try:
            conn = get_db(); cur = conn.cursor()
            for sql, params in statements:
                cur.execute(sql, params)
            conn.commit(); cur.close(); conn.close()
            return True
        except Exception as e:
            last_err = e
            if conn:
                try: conn.rollback()
                except Exception: pass
                try: conn.close()
                except Exception: pass
            print(f"DB write error (tentative {attempt + 1}): {e}")
    raise last_err

# ─────────────────────────────────────────────
#  INIT DB
# ─────────────────────────────────────────────

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
            name TEXT, email TEXT, password_hash TEXT NOT NULL, created_at TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY, username TEXT NOT NULL, created_at TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS user_data (
            username TEXT PRIMARY KEY,
            fridge_items TEXT DEFAULT '[]', shopping_list TEXT DEFAULT '[]',
            recipes TEXT DEFAULT '[]', settings TEXT DEFAULT '{}'
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS community_recipes (
            id TEXT PRIMARY KEY, author TEXT NOT NULL, author_name TEXT NOT NULL,
            recipe TEXT NOT NULL, likes TEXT DEFAULT '[]',
            comments TEXT DEFAULT '[]', created_at TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS cookie_consents (
            id TEXT PRIMARY KEY, username TEXT, accepted BOOLEAN NOT NULL,
            user_agent TEXT, created_at TEXT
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
            cache["sessions"][row["token"]] = {"username": row["username"], "created_at": row.get("created_at")}
        cur.execute("SELECT * FROM user_data")
        for row in dict_rows(cur, cur.fetchall()):
            cache["user_data"][row["username"]] = {
                "fridge_items": json.loads(row["fridge_items"] or "[]"),
                "shopping_list": json.loads(row["shopping_list"] or "[]"),
                "recipes":       json.loads(row["recipes"] or "[]"),
                "settings":      json.loads(row["settings"] or "{}")
            }
        save_cache(cache)

    cur.close(); conn.close()
    # Migration douce : ajouter la colonne email si elle n'existe pas encore
    try:
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT")
        conn.commit()
    except Exception:
        pass
    print(f"DB initialized — {len(cache['users'])} users chargés dans le cache")

try:
    init_db()
except Exception as e:
    print(f"DB init error: {e}")

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

def hash_password(password: str) -> str:
    """Retourne un hash bcrypt (résistant aux attaques par force brute)."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def verify_password(password: str, password_hash: str) -> bool:
    """Vérifie un mot de passe contre son hash bcrypt."""
    try:
        return bcrypt.checkpw(password.encode(), password_hash.encode())
    except Exception:
        return False

# Durée de vie des tokens : 30 jours.
TOKEN_TTL = timedelta(days=30)

# Code-barres : uniquement alphanumérique, tiret/underscore (bloque ../, injections d'URL).
_BARCODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

def _bearer_token():
    return request.headers.get("Authorization", "").replace("Bearer ", "").strip()

def _session_username(entry):
    """Supporte le nouveau format {username, created_at} et l'ancien (token -> username)."""
    if isinstance(entry, dict):
        return entry.get("username")
    return entry

def _session_expired(entry):
    if not isinstance(entry, dict):
        return False  # sessions héritées (sans horodatage) : non expirées de force
    created = entry.get("created_at")
    if not created:
        return False
    try:
        return datetime.now() - datetime.fromisoformat(created) > TOKEN_TTL
    except Exception:
        return False

def _async_delete_session(token):
    def write():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute("DELETE FROM sessions WHERE token = %s", (token,))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Session cleanup error: {e}")
    supabase_write(write)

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
            _async_delete_session(token)
            return None
        username = _session_username(entry)
        return cache["users"].get(username)

def get_product_info(barcode):
    import urllib.request
    url = f"https://world.openfoodfacts.org/api/v0/product/{barcode}.json"
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            data = json.loads(response.read().decode())
            if data.get("status") == 1:
                p = data["product"]
                return {
                    "barcode": barcode,
                    "name": p.get("product_name") or p.get("product_name_fr") or "Produit inconnu",
                    "brand": p.get("brands", ""),
                    "image": p.get("image_url", ""),
                    "categories": p.get("categories", ""),
                    "quantity": p.get("quantity", ""),
                    "nutriscore": p.get("nutriscore_grade", "").upper(),
                }
    except Exception as e:
        print(f"API error: {e}")
    return None

# ─────────────────────────────────────────────
#  AUTH
# ─────────────────────────────────────────────

@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    username_raw = data.get("username") or ""
    password = data.get("password") or ""
    name_raw = data.get("name") or ""
    email_raw = data.get("email") or ""
    # Validation de type : refuse les objets/tableaux (bloque l'injection d'opérateurs)
    if not isinstance(username_raw, str) or not isinstance(password, str) or not isinstance(name_raw, str) or not isinstance(email_raw, str):
        return jsonify({"success": False, "error": "Identifiants invalides"}), 400
    username = username_raw.strip().lower()
    name = name_raw.strip()
    email = email_raw.strip().lower()
    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400
    if email and "@" not in email:
        return jsonify({"success": False, "error": "Adresse e-mail invalide"}), 400
    if len(username) > 50 or len(name) > 50:
        return jsonify({"success": False, "error": "Identifiant ou nom trop long (50 caractères maximum)"}), 400
    if len(password) < 4:
        return jsonify({"success": False, "error": "Mot de passe trop court (4 caractères minimum)"}), 400
    if len(password) > 128:
        return jsonify({"success": False, "error": "Mot de passe trop long (128 caractères maximum)"}), 400
    with cache_lock:
        if username in cache["users"]:
            return jsonify({"success": False, "error": "Cet identifiant est déjà utilisé"}), 409
    user_id = str(uuid.uuid4())
    token = str(uuid.uuid4())
    now = datetime.now().isoformat()
    pw_hash = hash_password(password)
    # Écriture synchrone en base AVANT de toucher au cache : si la DB échoue, on n'a rien créé.
    try:
        db_write([
            ("INSERT INTO users (id,username,name,email,password_hash,created_at) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (user_id, username, name or username, email or None, pw_hash, now)),
            ("INSERT INTO user_data (username) VALUES (%s) ON CONFLICT DO NOTHING", (username,)),
            ("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (token, username, now)),
        ])
    except Exception:
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        cache["users"][username] = {"id": user_id, "username": username, "name": name or username,
                                    "email": email or None, "password_hash": pw_hash, "created_at": now}
        cache["sessions"][token] = {"username": username, "created_at": now}
        cache["user_data"][username] = {"fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}}
        save_cache(cache)
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": name or username}})


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    username_raw = data.get("username") or data.get("email") or ""
    password = data.get("password") or ""
    # Validation de type : refuse les objets/tableaux (bloque l'injection d'opérateurs)
    if not isinstance(username_raw, str) or not isinstance(password, str):
        return jsonify({"success": False, "error": "Identifiants invalides"}), 400
    username = username_raw.strip().lower()
    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400
    if len(username) > 50 or len(password) > 128:
        # Message neutre identique à un échec d'authentification
        return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401
    with cache_lock:
        user = cache["users"].get(username)
    # bcrypt est coûteux : on le vérifie hors du verrou pour ne pas sérialiser toutes les requêtes.
    if not user or not verify_password(password, user["password_hash"]):
        return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401
    token = str(uuid.uuid4())
    now = datetime.now().isoformat()
    try:
        db_write([("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                   (token, username, now))])
    except Exception:
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        cache["sessions"][token] = {"username": username, "created_at": now}
        save_cache(cache)
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": user["name"]}})


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    token = _bearer_token()
    with cache_lock:
        entry = cache["sessions"].get(token)
        username = _session_username(entry) if entry else None
    try:
        if username:
            db_write([("DELETE FROM sessions WHERE username = %s", (username,))])
        else:
            db_write([("DELETE FROM sessions WHERE token = %s", (token,))])
    except Exception:
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        if username:
            # Révoque TOUTES les sessions actives de l'utilisateur (déconnexion globale)
            for t in [t for t, e in cache["sessions"].items() if _session_username(e) == username]:
                cache["sessions"].pop(t, None)
        else:
            cache["sessions"].pop(token, None)
        save_cache(cache)
    return jsonify({"success": True})




@app.route("/api/auth/google", methods=["POST"])
def google_auth():
    """Connexion / inscription via Google OAuth (access_token côté client)."""
    import urllib.request as _ureq
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400

    access_token = data.get("access_token", "")
    email_raw    = data.get("email", "")
    name_raw     = data.get("name", "")
    google_id    = data.get("google_id", "")

    if not isinstance(access_token, str) or not isinstance(email_raw, str):
        return jsonify({"success": False, "error": "Données invalides"}), 400

    # Vérification du token Google auprès de l'API Google
    try:
        req = _ureq.Request(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={"Authorization": "Bearer " + access_token}
        )
        with _ureq.urlopen(req, timeout=5) as resp:
            profile = json.loads(resp.read().decode())
    except Exception:
        return jsonify({"success": False, "error": "Token Google invalide ou expiré"}), 401

    # L'email vérifié par Google est la source de vérité
    email = (profile.get("email") or email_raw).strip().lower()
    name  = (profile.get("name") or profile.get("given_name") or name_raw or email.split("@")[0]).strip()
    if not email:
        return jsonify({"success": False, "error": "Email introuvable"}), 400

    # Sanitize : username = "google_" + email (max 50 chars)
    username = ("google_" + email)[:50]

    with cache_lock:
        existing = cache["users"].get(username)

    if not existing:
        # Création automatique du compte Google
        user_id  = str(uuid.uuid4())
        token    = str(uuid.uuid4())
        now      = datetime.now().isoformat()
        pw_hash  = hash_password(str(uuid.uuid4()))  # mot de passe aléatoire, inutilisable
        try:
            db_write([
                ("INSERT INTO users (id,username,name,password_hash,created_at) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                    (user_id, username, name, pw_hash, now)),
                ("INSERT INTO user_data (username) VALUES (%s) ON CONFLICT DO NOTHING", (username,)),
                ("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                    (token, username, now)),
            ])
        except Exception:
            return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
        with cache_lock:
            cache["users"][username] = {"id": user_id, "username": username, "name": name,
                                        "password_hash": pw_hash, "created_at": now}
            cache["sessions"][token] = {"username": username, "created_at": now}
            cache["user_data"][username] = {"fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}}
            save_cache(cache)
    else:
        # Connexion au compte Google existant
        token = str(uuid.uuid4())
        now   = datetime.now().isoformat()
        try:
            db_write([("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                       (token, username, now))])
        except Exception:
            return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
        with cache_lock:
            cache["sessions"][token] = {"username": username, "created_at": now}
            save_cache(cache)

    return jsonify({"success": True, "token": token, "user": {"email": username, "name": name}})

@app.route("/api/auth/me", methods=["GET"])
def me():
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    return jsonify({"success": True, "user": {"email": user["username"], "name": user["name"]}})


@app.route("/api/auth/change-password", methods=["POST"])
def change_password():
    """Change le mot de passe et révoque TOUTES les sessions existantes (Finding 3/9)."""
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    old = data.get("old_password") or data.get("current_password") or ""
    new = data.get("new_password") or data.get("password") or ""
    if not isinstance(old, str) or not isinstance(new, str):
        return jsonify({"success": False, "error": "Mots de passe invalides"}), 400
    if not verify_password(old, user["password_hash"]):
        return jsonify({"success": False, "error": "Mot de passe actuel incorrect"}), 401
    if len(new) < 4:
        return jsonify({"success": False, "error": "Nouveau mot de passe trop court (4 caractères minimum)"}), 400
    if len(new) > 128:
        return jsonify({"success": False, "error": "Nouveau mot de passe trop long (128 caractères maximum)"}), 400
    username = user["username"]
    new_hash = hash_password(new)
    now = datetime.now().isoformat()
    new_token = str(uuid.uuid4())
    try:
        db_write([
            ("UPDATE users SET password_hash = %s WHERE username = %s", (new_hash, username)),
            ("DELETE FROM sessions WHERE username = %s", (username,)),
            ("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (new_token, username, now)),
        ])
    except Exception:
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        if username in cache["users"]:
            cache["users"][username]["password_hash"] = new_hash
        # Révoque toutes les sessions existantes…
        for t in [t for t, e in cache["sessions"].items() if _session_username(e) == username]:
            cache["sessions"].pop(t, None)
        # …puis émet un nouveau token pour l'appareil courant.
        cache["sessions"][new_token] = {"username": username, "created_at": now}
        save_cache(cache)
    return jsonify({"success": True, "token": new_token})


@app.route("/api/auth/account", methods=["DELETE"])
def delete_account():
    """Droit à l'effacement (RGPD art. 17) : supprime le compte et toutes ses données."""
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    data = request.get_json(silent=True) or {}
    password = data.get("password") if isinstance(data, dict) else None
    is_google = user["username"].startswith("google_")
    if is_google:
        if password != "__google_account__":
            return jsonify({"success": False, "error": "Action non autorisée"}), 403
    elif not isinstance(password, str) or not verify_password(password, user["password_hash"]):
        return jsonify({"success": False, "error": "Mot de passe incorrect"}), 401
    username = user["username"]
    # Effacement synchrone en base (une seule transaction) avant de purger le cache.
    conn = None
    try:
        conn = get_db(); cur = conn.cursor()
        # Supprime les recettes communautaires de l'utilisateur
        cur.execute("DELETE FROM community_recipes WHERE author = %s", (username,))
        # Retire ses commentaires et ses likes des recettes restantes
        cur.execute("SELECT id, comments, likes FROM community_recipes")
        for r in dict_rows(cur, cur.fetchall()):
            comments = json.loads(r["comments"] or "[]")
            likes = json.loads(r["likes"] or "[]")
            new_comments = [c for c in comments if c.get("author") != username]
            new_likes = [l for l in likes if l != username]
            if len(new_comments) != len(comments) or len(new_likes) != len(likes):
                cur.execute("UPDATE community_recipes SET comments = %s, likes = %s WHERE id = %s",
                    (json.dumps(new_comments), json.dumps(new_likes), r["id"]))
        cur.execute("DELETE FROM user_data WHERE username = %s", (username,))
        cur.execute("DELETE FROM sessions WHERE username = %s", (username,))
        cur.execute("DELETE FROM users WHERE username = %s", (username,))
        conn.commit(); cur.close(); conn.close()
    except Exception as e:
        if conn:
            try: conn.rollback(); conn.close()
            except Exception: pass
        print(f"delete-account error: {e}")
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        cache["users"].pop(username, None)
        cache["user_data"].pop(username, None)
        for t in [t for t, e in cache["sessions"].items() if _session_username(e) == username]:
            cache["sessions"].pop(t, None)
        save_cache(cache)
    return jsonify({"success": True})

# ─────────────────────────────────────────────
#  CONSENTEMENT COOKIES (RGPD) — enregistré même en mode invité
# ─────────────────────────────────────────────

@app.route("/api/cookie-consent", methods=["POST"])
@limiter.limit("20 per minute")
def set_cookie_consent_route():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("accepted"), bool):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    accepted = data["accepted"]
    # Optionnel : rattache la réponse à l'utilisateur connecté, sinon reste anonyme.
    user = get_user_by_token(_bearer_token())
    username = user["username"] if user else None
    consent_id = str(uuid.uuid4())
    user_agent = (request.headers.get("User-Agent") or "")[:500]
    created_at = datetime.now().isoformat()
    try:
        db_write([(
            "INSERT INTO cookie_consents (id, username, accepted, user_agent, created_at) VALUES (%s, %s, %s, %s, %s)",
            (consent_id, username, accepted, user_agent, created_at)
        )])
    except Exception as e:
        print(f"cookie-consent error: {e}")
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    return jsonify({"success": True, "id": consent_id})

# ─────────────────────────────────────────────
#  USER DATA
# ─────────────────────────────────────────────

@app.route("/api/userdata/<key>", methods=["GET"])
def get_userdata(key):
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    # Whitelist stricte : empêche tout accès hors des clés prévues (anti-traversal).
    allowed = ["fridge_items", "shopping_list", "recipes", "settings"]
    if key not in allowed:
        return jsonify({"success": False, "error": "Clé non autorisée"}), 400
    with cache_lock:
        udata = cache["user_data"].get(user["username"], {})
        value = udata.get(key, {} if key == "settings" else [])
    return jsonify({"success": True, "data": value})


@app.route("/api/userdata/<key>", methods=["POST"])
def set_userdata(key):
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    # Whitelist stricte : empêche tout accès hors des clés prévues (anti-traversal).
    allowed = ["fridge_items", "shopping_list", "recipes", "settings"]
    if key not in allowed:
        return jsonify({"success": False, "error": "Clé non autorisée"}), 400
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    new_data = body.get("data")
    username = user["username"]
    # Sécurité : key est validé contre la whitelist avant d'arriver ici
    col_map = {
        "fridge_items": "fridge_items",
        "shopping_list": "shopping_list",
        "recipes": "recipes",
        "settings": "settings",
    }
    safe_col = col_map[key]
    payload = json.dumps(new_data)
    sql = (
        f"INSERT INTO user_data (username, {safe_col}) VALUES (%s, %s) "
        f"ON CONFLICT (username) DO UPDATE SET {safe_col} = %s"
    )
    try:
        db_write([(sql, (username, payload, payload))])
    except Exception:
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        if username not in cache["user_data"]:
            cache["user_data"][username] = {"fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}}
        cache["user_data"][username][key] = new_data
        save_cache(cache)
    return jsonify({"success": True})

# ─────────────────────────────────────────────
#  SCAN
# ─────────────────────────────────────────────

@app.route("/api/scan/<barcode>", methods=["GET"])
def scan_product(barcode):
    if not _BARCODE_RE.match(barcode or ""):
        return jsonify({"success": False, "error": "Code-barres invalide"}), 400
    product = get_product_info(barcode)
    if product:
        return jsonify({"success": True, "product": product})
    return jsonify({"success": False, "error": "Produit non trouvé"}), 404


@app.route("/api/scan/image", methods=["POST"])
def scan_image():
    # Authentification requise
    if not get_user_by_token(_bearer_token()):
        return jsonify({"success": False, "error": "Non connecté"}), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    image_data = data.get("image", "")
    if not isinstance(image_data, str) or not image_data:
        return jsonify({"success": False, "error": "Image manquante ou invalide"}), 400
    if len(image_data) > 8_000_000:  # ~6 Mo binaire après base64
        return jsonify({"success": False, "error": "Image trop volumineuse"}), 413
    try:
        import cv2, numpy as np, base64
        if "," in image_data:
            image_data = image_data.split(",")[1]
        img_bytes = base64.b64decode(image_data)
        img_array = np.frombuffer(img_bytes, dtype=np.uint8)
        img = cv2.imdecode(img_array, cv2.IMREAD_COLOR)
        if img is None:
            return jsonify({"success": False, "error": "Image invalide"}), 400
        detector = cv2.barcode.BarcodeDetector()
        ok, decoded, _, _ = detector.detectAndDecodeWithType(img)
        if ok and decoded and decoded[0] and _BARCODE_RE.match(decoded[0]):
            product = get_product_info(decoded[0])
            return jsonify({"success": True, "barcode": decoded[0], "product": product})
        gray = cv2.equalizeHist(cv2.cvtColor(img, cv2.COLOR_BGR2GRAY))
        ok2, decoded2, _, _ = detector.detectAndDecodeWithType(cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR))
        if ok2 and decoded2 and decoded2[0] and _BARCODE_RE.match(decoded2[0]):
            product = get_product_info(decoded2[0])
            return jsonify({"success": True, "barcode": decoded2[0], "product": product})
        return jsonify({"success": False, "error": "Aucun code-barres détecté"}), 404
    except Exception as e:
        # Ne jamais renvoyer la stack interne (OpenCV, traceback Python) au client
        print(f"scan_image error: {e}")
        return jsonify({"success": False, "error": "Erreur lors du traitement de l'image"}), 500

# ─────────────────────────────────────────────
#  MODÉRATION IA
# ─────────────────────────────────────────────
import os, json as _json, re, urllib.request

def moderate_content(text, content_type="recette"):
    """Retourne (ok: bool, reason: str). Appel Anthropic."""
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        return True, ""
    prompt = (
        "Tu es un modérateur pour une app de cuisine familiale. "
        "Analyse ce contenu de type '" + content_type + "' et réponds UNIQUEMENT en JSON: "
        '{\"ok\": true, \"reason\": \"\"}. '
        "Refuse si: spam, contenu haineux, insultes, contenu adulte, hors-sujet total. "
        "Accepte les recettes imparfaites et commentaires constructifs. "
        "Contenu: " + text[:500]
    )
    try:
        payload = _json.dumps({
            "model": "claude-haiku-4-5-20251001",
            "max_tokens": 100,
            "messages": [{"role": "user", "content": prompt}]
        }).encode()
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01"
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = _json.loads(resp.read().decode())
            result_text = data["content"][0]["text"].strip()
            m = re.search(r'\{.*\}', result_text, re.DOTALL)
            if m:
                result = _json.loads(m.group())
                return result.get("ok", True), result.get("reason", "")
    except Exception as e:
        print("Moderation error:", e)
    return True, ""

# ─────────────────────────────────────────────
#  COMMUNAUTÉ
# ─────────────────────────────────────────────

@app.route("/api/community", methods=["GET"])
def get_community():
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT * FROM community_recipes ORDER BY created_at DESC")
        rows = dict_rows(cur, cur.fetchall())
        cur.close(); conn.close()
        result = []
        for r in rows:
            result.append({
                "id": r["id"], "author": r["author"], "author_name": r["author_name"],
                "recipe": json.loads(r["recipe"]),
                "likes": json.loads(r["likes"] or "[]"),
                "comments": json.loads(r["comments"] or "[]"),
                "created_at": r["created_at"]
            })
        return jsonify({"success": True, "recipes": result})
    except Exception as e:
        print(f"community endpoint error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500


@app.route("/api/community", methods=["POST"])
def post_community():
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"success": False, "error": "Requête invalide"}), 400
        recipe = body.get("recipe")
        if not isinstance(recipe, dict):
            return jsonify({"success": False, "error": "Recette manquante"}), 400
        # Limites de taille (anti-DoS / pollution de base)
        if len(str(recipe.get("name", ""))) > 200 or len(str(recipe.get("description", ""))) > 2000:
            return jsonify({"success": False, "error": "Recette trop longue"}), 400
        recipe_text = str(recipe.get("name","")) + " " + str(recipe.get("description","")) + " " + " ".join(recipe.get("steps",[]) if isinstance(recipe.get("steps",[]), list) else [])
        ok_mod, reason_mod = moderate_content(recipe_text, "recette")
        if not ok_mod:
            return jsonify({"success": False, "error": "Recette refusée par la modération : " + (reason_mod or "contenu inapproprié")}), 400
        recipe_id = str(uuid.uuid4())
        now = datetime.now().isoformat()
        conn = get_db(); cur = conn.cursor()
        cur.execute(
            "INSERT INTO community_recipes (id,author,author_name,recipe,likes,comments,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (recipe_id, user["username"], user["name"], json.dumps(recipe), "[]", "[]", now))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True, "id": recipe_id})
    except Exception as e:
        print(f"community endpoint error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500


@app.route("/api/community/<recipe_id>/like", methods=["POST"])
def like_community(recipe_id):
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT likes FROM community_recipes WHERE id = %s", (recipe_id,))
        row = dict_row(cur, cur.fetchone())
        if not row:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Recette introuvable"}), 404
        # Déduplication : un utilisateur ne peut apparaître qu'une seule fois (nettoie les doublons hérités)
        likes = list(dict.fromkeys(json.loads(row["likes"] or "[]")))
        if user["username"] in likes:
            likes.remove(user["username"])
        else:
            likes.append(user["username"])
        cur.execute("UPDATE community_recipes SET likes = %s WHERE id = %s", (json.dumps(likes), recipe_id))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True, "likes": likes})
    except Exception as e:
        print(f"community endpoint error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500


@app.route("/api/community/<recipe_id>/comment", methods=["POST"])
def comment_community(recipe_id):
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"success": False, "error": "Requête invalide"}), 400
        text_raw = body.get("text")
        if not isinstance(text_raw, str):
            return jsonify({"success": False, "error": "Commentaire invalide"}), 400
        text = text_raw.strip()
        if not text:
            return jsonify({"success": False, "error": "Commentaire vide"}), 400
        if len(text) > 1000:
            return jsonify({"success": False, "error": "Commentaire trop long (1000 caractères maximum)"}), 400
        ok_mod, reason_mod = moderate_content(text, "commentaire")
        if not ok_mod:
            return jsonify({"success": False, "error": "Commentaire refusé par la modération : " + (reason_mod or "contenu inapproprié")}), 400
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT comments FROM community_recipes WHERE id = %s", (recipe_id,))
        row = dict_row(cur, cur.fetchone())
        if not row:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Recette introuvable"}), 404
        comments = json.loads(row["comments"] or "[]")
        comment = {"id": str(uuid.uuid4()), "author": user["username"],
                   "author_name": user["name"], "text": text,
                   "created_at": datetime.now().isoformat()}
        comments.append(comment)
        cur.execute("UPDATE community_recipes SET comments = %s WHERE id = %s", (json.dumps(comments), recipe_id))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True, "comment": comment})
    except Exception as e:
        print(f"community endpoint error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500


@app.route("/api/community/<recipe_id>", methods=["DELETE"])
def delete_community(recipe_id):
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT author FROM community_recipes WHERE id = %s", (recipe_id,))
        row = dict_row(cur, cur.fetchone())
        if not row:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Recette introuvable"}), 404
        if row["author"] != user["username"]:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Pas autorisé"}), 403
        cur.execute("DELETE FROM community_recipes WHERE id = %s", (recipe_id,))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True})
    except Exception as e:
        print(f"delete_community error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500


@app.route("/api/community/<recipe_id>/comment/<comment_id>", methods=["DELETE"])
def delete_comment(recipe_id, comment_id):
    """Suppression d'un commentaire par son auteur (RGPD art. 17)."""
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT comments FROM community_recipes WHERE id = %s", (recipe_id,))
        row = dict_row(cur, cur.fetchone())
        if not row:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Recette introuvable"}), 404
        comments = json.loads(row["comments"] or "[]")
        target = next((c for c in comments if c.get("id") == comment_id), None)
        if not target:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Commentaire introuvable"}), 404
        if target.get("author") != user["username"]:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Pas autorisé"}), 403
        comments = [c for c in comments if c.get("id") != comment_id]
        cur.execute("UPDATE community_recipes SET comments = %s WHERE id = %s", (json.dumps(comments), recipe_id))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True})
    except Exception as e:
        print(f"delete_comment error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500

# ─────────────────────────────────────────────
#  PROXY GROQ — rotation automatique des clés
# ─────────────────────────────────────────────
import urllib.request as _url_req
import json as _json_mod
import threading as _threading

# Les 4 clés Groq sont lues depuis les variables d'environnement.
# Sur Railway / Render / Vercel, définir GROQ_API_KEY_1 à GROQ_API_KEY_4.
_GROQ_KEYS = [
    k for k in [
        os.environ.get("GROQ_API_KEY_1", ""),
        os.environ.get("GROQ_API_KEY_2", ""),
        os.environ.get("GROQ_API_KEY_3", ""),
        os.environ.get("GROQ_API_KEY_4", ""),
    ] if k.strip()
]
_groq_key_index = 0
_groq_key_lock = _threading.Lock()

def _get_groq_key():
    with _groq_key_lock:
        if not _GROQ_KEYS:
            return None
        return _GROQ_KEYS[_groq_key_index % len(_GROQ_KEYS)]

def _rotate_groq_key(reason=""):
    global _groq_key_index
    with _groq_key_lock:
        old = _groq_key_index
        _groq_key_index = (_groq_key_index + 1) % max(len(_GROQ_KEYS), 1)
        print(f"[Groq] Rotation clé {old + 1} → {_groq_key_index + 1} (raison: {reason})")

# Provider IA : Gemini (API native generateContent) en priorité si configuré, sinon Groq.
# On utilise l'API native (header x-goog-api-key) car les clés "AQ." (2026) échouent sur l'endpoint OpenAI-compat.
_GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
_GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3-flash-preview").strip()

def _to_gemini_request(filtered):
    """OpenAI (messages) -> requête Gemini native (contents + systemInstruction + generationConfig)."""
    contents, system_parts = [], []
    for m in filtered.get("messages", []):
        if not isinstance(m, dict):
            continue
        text = m.get("content")
        text = "" if text is None else (text if isinstance(text, str) else str(text))
        if m.get("role") == "system":
            system_parts.append(text)
        else:
            contents.append({"role": "model" if m.get("role") == "assistant" else "user",
                             "parts": [{"text": text}]})
    gen_cfg = {}
    if "temperature" in filtered: gen_cfg["temperature"] = filtered["temperature"]
    if "top_p" in filtered:       gen_cfg["topP"] = filtered["top_p"]
    # Gemini 3 Flash "réfléchit" et consomme une partie du budget de sortie : un max_tokens
    # trop bas (ex: 1024) tronque la réponse. On garantit un plancher généreux.
    _mt = filtered.get("max_tokens")
    gen_cfg["maxOutputTokens"] = max(_mt, 8192) if isinstance(_mt, int) else 8192
    req = {"contents": contents}
    if system_parts: req["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
    if gen_cfg:      req["generationConfig"] = gen_cfg
    return req

def _from_gemini_response(data):
    """Réponse Gemini native -> forme OpenAI (choices[0].message.content), pour ne pas toucher au frontend."""
    text = ""; finish = "stop"
    try:
        cands = data.get("candidates", [])
        if cands:
            parts = cands[0].get("content", {}).get("parts", [])
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
            fr = cands[0].get("finishReason", "STOP")
            finish = {"STOP": "stop", "MAX_TOKENS": "length"}.get(fr, "stop")
    except Exception:
        pass
    return {"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": finish}]}

def _ai_rate_limit():
    # Invités (non connectés) : limite stricte par IP. Membres connectés : plus généreux.
    return "30 per minute" if get_user_by_token(_bearer_token()) else "5 per minute"

# ─────────────────────────────────────────────
#  SCAN TICKET DE CAISSE (Gemini Vision)
#  Reçoit une photo de ticket en base64, demande à Gemini d'en extraire
#  la liste des produits achetés, renvoie une liste structurée pour
#  pré-remplir l'ajout au frigo côté frontend.
# ─────────────────────────────────────────────
_RECEIPT_PROMPT = (
    "Tu analyses une photo de ticket de caisse (supermarché). "
    "Extrait la liste des produits alimentaires achetés. "
    "Ignore les lignes qui ne sont pas des produits (total, TVA, carte de fidélité, "
    "numéro de caisse, remises, etc.). "
    "Pour chaque produit, devine une icône emoji pertinente, une quantité si elle est visible "
    "(sinon laisse vide), et une catégorie courte. "
    "Nettoie les noms (enlève les codes, abréviations de caisse) pour qu'ils soient lisibles. "
    "Estime aussi une date de péremption réaliste pour chaque produit, en te basant sur la date "
    "d'achat indiquée sur le ticket (si elle est visible) ou sur la date du jour sinon, et sur la "
    "durée de conservation typique du produit non ouvert, à température ambiante ou au réfrigérateur "
    "selon le cas. Base-toi sur ces repères selon le type de produit (à adapter au cas par cas, ce ne "
    "sont que des ordres de grandeur) :\n"
    "- Viande, poisson, charcuterie ou plat préparé frais (rayon frais, non surgelé) : 2 à 5 jours.\n"
    "- Produits laitiers frais (lait pasteurisé, yaourt, fromage frais, crème) : 1 à 3 semaines.\n"
    "- Fromages affinés/à pâte dure : 3 à 8 semaines.\n"
    "- Fruits et légumes frais : 4 jours à 2 semaines selon le produit.\n"
    "- Pain frais : 2 à 4 jours. Pain de mie industriel : 1 à 2 semaines.\n"
    "- Œufs : 3 à 4 semaines.\n"
    "- Surgelés : 6 à 12 mois.\n"
    "- Boissons industrielles non ouvertes (sodas, jus de fruits longue conservation, thés glacés en "
    "bouteille ou canette, eau, bières) : 6 mois à 1 an, JAMAIS le jour même ni quelques jours.\n"
    "- Épicerie sèche, conserves, pâtes, riz, céréales, biscuits, chocolat, condiments : 6 mois à 2 ans.\n"
    "Ne mets jamais une date de péremption égale ou proche (moins de 4 jours) de la date d'achat/du jour, "
    "sauf s'il s'agit explicitement d'un produit frais périssable (viande, poisson, plat préparé frais, "
    "produit traiteur, pâtisserie fraîche). Dans le doute sur un produit, préfère une estimation plus "
    "longue (quelques semaines à quelques mois) plutôt qu'une date trop proche. "
    "Réponds UNIQUEMENT avec du JSON valide, sans texte avant ni après, sans commentaires, "
    "sans trailing commas, au format exact suivant (la date au format AAAA-MM-JJ) :\n"
    '{"products": [{"name": "Nom du produit", "quantity": "500g", "emoji": "🥛", "expiry_date": "2026-07-15"}]}'
)

@app.route("/api/scan-receipt", methods=["POST"])
@limiter.limit(_ai_rate_limit)
def scan_receipt():
    """Analyse une photo de ticket de caisse via Groq Vision et renvoie
    la liste des produits détectés (pour ajout en masse au frigo)."""
    if not _GROQ_KEYS:
        return jsonify({"success": False, "error": "Scan de ticket indisponible (IA non configurée)"}), 503

    body = request.get_json(silent=True)
    if not body or not body.get("image"):
        return jsonify({"success": False, "error": "Image manquante"}), 400

    image_b64 = body["image"]
    # Accepte un data URL ("data:image/jpeg;base64,...") ou du base64 brut
    mime_type = "image/jpeg"
    if image_b64.startswith("data:"):
        try:
            header, image_b64 = image_b64.split(",", 1)
            mime_type = header.split(":")[1].split(";")[0] or mime_type
        except Exception:
            pass

    today_str = datetime.utcnow().strftime("%Y-%m-%d")
    receipt_prompt = _RECEIPT_PROMPT + f"\nDate du jour (si aucune date n'est lisible sur le ticket) : {today_str}."

    groq_payload = {
        "model": "meta-llama/llama-4-scout-17b-16e-instruct",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": receipt_prompt},
                {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}}
            ]
        }],
        "temperature": 0.2,
        "max_tokens": 4096,
    }
    payload = _json_mod.dumps(groq_payload).encode("utf-8")

    for attempt in range(len(_GROQ_KEYS)):
        key = _get_groq_key()
        try:
            req = _url_req.Request(
                "https://api.groq.com/openai/v1/chat/completions",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + key,
                    "User-Agent": "Mozilla/5.0 (compatible; FrigoApp/1.0)",
                },
                method="POST",
            )
            with _url_req.urlopen(req, timeout=60) as resp:
                data = _json_mod.loads(resp.read().decode("utf-8"))

            text = data["choices"][0]["message"]["content"].strip()
            jsonStr = re.sub(r"```json\s*|```\s*", "", text, flags=re.IGNORECASE)
            match = re.search(r"\{[\s\S]*\}", jsonStr)
            if not match:
                return jsonify({"success": False, "error": "Réponse IA invalide"}), 502
            jsonStr = re.sub(r",\s*([}\]])", r"\1", match.group(0))
            parsed = _json_mod.loads(jsonStr)
            products = parsed.get("products", [])
            if not isinstance(products, list):
                products = []
            return jsonify({"success": True, "products": products})

        except _url_req.HTTPError as e:
            status = e.code
            msg = f"HTTP {status}"
            try:
                raw = e.read().decode("utf-8")
                try:
                    err_body = _json_mod.loads(raw)
                    msg = err_body.get("error", {}).get("message", msg)
                except Exception:
                    msg = f"HTTP {status} (non-JSON): {raw[:300]}"
            except Exception:
                pass
            print(f"[Groq receipt] clé {(_groq_key_index % len(_GROQ_KEYS)) + 1}: {msg}")
            if status in (401, 403, 429) or status >= 500:
                _rotate_groq_key(f"HTTP {status}")
                continue
            return jsonify({"success": False, "error": "Service IA indisponible"}), 502
        except Exception as e:
            print(f"[Groq receipt] clé {(_groq_key_index % len(_GROQ_KEYS)) + 1}: {str(e)}")
            _rotate_groq_key(str(e))

    return jsonify({"success": False, "error": "Erreur lors de l'analyse du ticket"}), 503

@app.route("/api/groq", methods=["POST"])
@limiter.limit(_ai_rate_limit)
def groq_proxy():
    """Proxy IA (compatible OpenAI) : Groq par défaut (recettes, etc.),
    ou Gemini si le frontend envoie explicitement {"provider": "gemini"} (chat textuel).
    Accessible aux invités, mais rate-limité par IP (plus strict si non connecté)."""
    body = request.get_json(silent=True)
    if not body:
        return jsonify({"error": "Corps JSON manquant"}), 400

    # Choix du provider demandé par le frontend. Par défaut : Groq.
    provider = str(body.get("provider", "groq")).lower()

    # Sécurité : on n'autorise que les champs légitimes
    allowed_fields = {"model", "messages", "temperature", "max_tokens", "stream",
                      "top_p", "stop", "response_format"}
    filtered = {k: v for k, v in body.items() if k in allowed_fields}
    if "messages" not in filtered:
        return jsonify({"error": "Champ 'messages' requis"}), 400

    # ── Gemini (API native generateContent) — utilisé pour le chat textuel ──
    if provider == "gemini":
        if not _GEMINI_API_KEY:
            return jsonify({"error": "Gemini non configuré sur le serveur"}), 503
        url = ("https://generativelanguage.googleapis.com/v1beta/models/"
               + _GEMINI_MODEL + ":generateContent")
        payload = _json_mod.dumps(_to_gemini_request(filtered)).encode("utf-8")
        for attempt in range(3):
            try:
                req = _url_req.Request(
                    url, data=payload,
                    headers={"Content-Type": "application/json",
                             "x-goog-api-key": _GEMINI_API_KEY},
                    method="POST",
                )
                with _url_req.urlopen(req, timeout=60) as resp:
                    data = _json_mod.loads(resp.read().decode("utf-8"))
                return jsonify(_from_gemini_response(data))
            except _url_req.HTTPError as e:
                detail = ""
                try: detail = e.read().decode("utf-8")[:300]
                except Exception: pass
                print(f"[Gemini] HTTP {e.code} (essai {attempt + 1}/3): {detail}")
                # 429 / 5xx = surcharge temporaire côté Google -> on retente avec backoff
                if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                return jsonify({"error": "Service IA indisponible"}), 502
            except Exception as e:
                print(f"[Gemini] {e} (essai {attempt + 1}/3)")
                if attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                return jsonify({"error": "Service IA temporairement indisponible"}), 503

    # ── Groq (rotation des clés) — utilisé pour les recettes et par défaut ──
    if not _GROQ_KEYS:
        return jsonify({"error": "Aucune clé IA configurée sur le serveur"}), 503

    for attempt in range(len(_GROQ_KEYS)):
        key = _get_groq_key()
        try:
            payload = _json_mod.dumps(filtered).encode("utf-8")
            req = _url_req.Request(
                "https://api.groq.com/openai/v1/chat/completions",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + key,
                    "User-Agent": "Mozilla/5.0 (compatible; FrigoApp/1.0)",
                },
                method="POST",
            )
            with _url_req.urlopen(req, timeout=30) as resp:
                data = _json_mod.loads(resp.read().decode("utf-8"))
                return jsonify(data)
        except _url_req.HTTPError as e:
            status = e.code
            msg = f"HTTP {status}"
            try:
                raw = e.read().decode("utf-8")
                try:
                    err_body = _json_mod.loads(raw)
                    msg = err_body.get("error", {}).get("message", msg)
                except Exception:
                    msg = f"HTTP {status} (non-JSON): {raw[:300]}"
            except Exception:
                pass
            # Détail loggé côté serveur uniquement (ne fuite pas l'index de clé au client)
            print(f"[Groq] clé {(_groq_key_index % len(_GROQ_KEYS)) + 1}: {msg}")
            if status in (401, 403, 429):
                _rotate_groq_key(f"HTTP {status}")
                continue
            # Erreur serveur Groq : on tente la clé suivante
            if status >= 500:
                _rotate_groq_key(f"server_{status}")
                continue
            # Autre erreur HTTP non récupérable : message générique
            return jsonify({"error": "Service IA indisponible"}), status
        except Exception as e:
            print(f"[Groq] clé {(_groq_key_index % len(_GROQ_KEYS)) + 1}: {str(e)}")
            _rotate_groq_key(str(e))

    return jsonify({"error": "Service IA temporairement indisponible"}), 503

# ─────────────────────────────────────────────
#  HEALTH
# ─────────────────────────────────────────────

@app.route("/api/health", methods=["GET"])
def health():
    with cache_lock:
        nb_users = len(cache["users"])
        nb_sessions = len(cache["sessions"])
    return jsonify({"status": "ok", "cache": {"users": nb_users, "sessions": nb_sessions},
                    "timestamp": datetime.now().isoformat()})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

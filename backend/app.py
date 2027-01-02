from flask import Flask, request, jsonify, make_response
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
import pg8000
import threading
import bcrypt
import hashlib
import hmac
import secrets
import io
import urllib.parse
import urllib.request
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)

# Derrière le proxy de Render : sans ça, get_remote_address() renvoie l'IP du proxy
# pour TOUT LE MONDE et la limitation de débit bloque (ou protège) tous les utilisateurs d'un coup.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0)

import ipaddress as _ipaddr

def _client_ip():
    """Vraie IP du visiteur sur Render. Tout le trafic passe par Cloudflare, qui ajoute True-Client-IP /
    CF-Connecting-IP (non falsifiables par le client). X-Forwarded-For, lui, se termine par l'IP d'un serveur
    Cloudflare qui change d'une requête à l'autre : ne pas s'en servir pour identifier quelqu'un."""
    for h in ("True-Client-IP", "CF-Connecting-IP"):
        v = (request.headers.get(h) or "").strip()
        if v:
            try:
                return str(_ipaddr.ip_address(v))
            except ValueError:
                pass
    return get_remote_address() or "unknown"

# Taille maximale d'une requête (anti-DoS) : 10 Mo (photos de tickets en base64)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

# Client ID Google OAuth (valeur publique, déjà présente dans login.html).
# Sert à vérifier que le jeton Google a bien été émis POUR ce site.
GOOGLE_CLIENT_ID = os.environ.get(
    "GOOGLE_CLIENT_ID",
    "841845279921-bcu2ks1tqfa28o3ivhn58d73suk8vq1c.apps.googleusercontent.com",
).strip()

# ─────────────────────────────────────────────
#  CORS — restreint aux origines autorisées
# ─────────────────────────────────────────────
_ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "").split(",")
_ALLOWED_ORIGINS = [o.strip() for o in _ALLOWED_ORIGINS if o.strip()]
if not _ALLOWED_ORIGINS:
    # Fallback développement local uniquement
    _ALLOWED_ORIGINS = ["http://localhost:3000", "http://localhost:5000"]
# Pas de cookies : l'authentification passe par l'en-tête Authorization, donc pas de credentials. Début pour morpion
CORS(app, resources={
    r"/api/groq": {
        "origins": _ALLOWED_ORIGINS + ["null"],
        "allow_headers": ["Content-Type", "Authorization", "X-Device-Id"],
        "methods": ["POST", "OPTIONS"]
    },
    r"/api/*": {
        "origins": _ALLOWED_ORIGINS
    }
}, supports_credentials=False)
# Fin Ancien : CORS(app, origins=_ALLOWED_ORIGINS, supports_credentials=False)

# ─────────────────────────────────────────────
#  RATE LIMITING — protège les endpoints sensibles du brute force
# ─────────────────────────────────────────────
limiter = Limiter(
    key_func=_client_ip,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)

def _login_username_key():
    """Clé de limitation par identifiant visé (protège un compte contre le brute force distribué)."""
    data = request.get_json(silent=True)
    u = ""
    if isinstance(data, dict):
        raw = data.get("username") or data.get("email") or ""
        u = raw.strip().lower()[:50] if isinstance(raw, str) else ""
    return "login-user:" + u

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
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-site"
    resp.headers["Cache-Control"] = "no-store"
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

cache_lock = threading.Lock()
EMPTY_CACHE = {"users": {}, "sessions": {}, "user_data": {}}

def load_cache():
    # Le cache vit uniquement en mémoire, reconstruit depuis la base au démarrage.
    # (Avant : écrit dans cache.json en clair, avec hash des mots de passe et jetons de session.)
    return json.loads(json.dumps(EMPTY_CACHE))

def save_cache(c):
    # Volontairement vide : aucune donnée sensible n'est écrite sur le disque.
    return None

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

# Partage de recette par code
SHARE_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"   # sans I, L, O, 0, 1 (évite les confusions à la lecture)
SHARE_CODE_LEN = 8
SHARE_TTL_DAYS = 90   # durée de validité d'un code (minimisation des données)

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
        CREATE TABLE IF NOT EXISTS credits (
            owner TEXT PRIMARY KEY, balance INTEGER NOT NULL, last_refill TEXT NOT NULL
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
    cur.execute("""
        CREATE TABLE IF NOT EXISTS shared_recipes (
            code TEXT PRIMARY KEY, author TEXT NOT NULL, recipe TEXT NOT NULL,
            recipe_hash TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL
        )
    """)
    cur.execute("CREATE TABLE IF NOT EXISTS garden (username TEXT PRIMARY KEY, log TEXT DEFAULT '[]', pseudo TEXT, grp TEXT)")
    cur.execute("ALTER TABLE garden ENABLE ROW LEVEL SECURITY")   # API publique Supabase : aucun accès
    cur.execute("CREATE INDEX IF NOT EXISTS shared_recipes_author_idx ON shared_recipes (author, recipe_hash)")
    cur.execute("ALTER TABLE shared_recipes ENABLE ROW LEVEL SECURITY")   # API publique Supabase : aucun accès
    cur.execute("DELETE FROM shared_recipes WHERE expires_at < %s", (datetime.now(timezone.utc).isoformat(),))
    # Toutes les tables contenant des données : fermées à l'API publique Supabase
    for table in ("users", "sessions", "credits", "user_data", "community_recipes", "cookie_consents"):
        cur.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    # Migration : ajouter email si la table existait avant cette colonne
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT")
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN DEFAULT FALSE")
    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS theme TEXT DEFAULT 'dark'")
    # Migration sécurité : les jetons sont désormais stockés HACHÉS (SHA-256 = 64 caractères hex).
    # Les anciens jetons en clair (36 caractères) sont supprimés : les utilisateurs devront se reconnecter une fois.
    cur.execute("DELETE FROM sessions WHERE length(token) <> 64")
    # Purge des sessions expirées (minimisation / durée de conservation)
    cur.execute("SELECT token, created_at FROM sessions")
    for tok, created in cur.fetchall():
        if _session_expired({"created_at": created}):
            cur.execute("DELETE FROM sessions WHERE token = %s", (tok,))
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
    print(f"DB initialized — {len(cache['users'])} users chargés dans le cache")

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

def _new_token():
    """Jeton aléatoire cryptographiquement sûr (256 bits)."""
    return secrets.token_urlsafe(32)

def _hash_token(token):
    """Seul le hash du jeton est stocké (base + cache) : une fuite de la base ne donne pas de sessions valides."""
    return hashlib.sha256((token or "").encode()).hexdigest()

# Hash factice : on fait quand même un bcrypt si l'utilisateur n'existe pas (anti-énumération par temps de réponse)
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt()).decode()

def _clean_name(value):
    """Retire les caractères de contrôle et < > des noms affichés (défense en profondeur contre le XSS)."""
    return re.sub(r"[\x00-\x1f\x7f<>]", "", value or "").strip()

def _public_id(username):
    """Identifiant public pseudonyme (évite d'exposer les e-mails des comptes Google dans la communauté)."""
    secret = (os.environ.get("PUBLIC_ID_SECRET") or os.environ.get("DB_PASSWORD") or "dev").encode()
    return "u_" + hmac.new(secret, username.encode(), hashlib.sha256).hexdigest()[:20]

def _mask_user(username, me):
    return username if (me and username == me) else _public_id(username)

# Longueur minimale des mots de passe (OWASP : 8 minimum)
MIN_PASSWORD_LEN = 8

# Code-barres : uniquement alphanumérique, tiret/underscore (bloque ../, injections d'URL).
_BARCODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

def _bearer_token():
    h = request.headers.get("Authorization", "")
    return h[7:].strip() if h.startswith("Bearer ") else ""

def _session_username(entry):
    """Supporte le nouveau format {username, created_at} et l'ancien (token -> username)."""
    if isinstance(entry, dict):
        return entry.get("username")
    return entry

def _session_expired(entry):
    if not isinstance(entry, dict):
        return True  # sessions héritées (sans horodatage) : considérées comme expirées
    created = entry.get("created_at")
    if not created:
        return True
    try:
        return datetime.now() - datetime.fromisoformat(created) > TOKEN_TTL
    except Exception:
        return True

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
    th = _hash_token(token)
    with cache_lock:
        entry = cache["sessions"].get(th)
        if not entry:
            return None
        if _session_expired(entry):
            cache["sessions"].pop(th, None)
            _async_delete_session(th)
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

# Initialisation de la base (après la définition des helpers dont init_db a besoin)
try:
    init_db()
except Exception as e:
    print(f"DB init error: {e}")


# ─────────────────────────────────────────────
#  CODE DE CONFIRMATION PAR E-MAIL (API HTTPS)
# ─────────────────────────────────────────────
CODE_TTL = timedelta(minutes=10)   # durée de validité du code
CODE_MAX_ATTEMPTS = 5              # essais max avant invalidation du code

def _code_hash(username, code):
    secret = (os.environ.get("EMAIL_CODE_SECRET") or os.environ.get("DB_PASSWORD") or "dev").encode()
    return hmac.new(secret, f"{username}:{code}".encode(), hashlib.sha256).hexdigest()

def _new_code():
    """Code à 6 chiffres cryptographiquement aléatoire."""
    return f"{secrets.randbelow(1000000):06d}"

def send_email(to, subject, text, html):
    """Envoi via API HTTPS (port 443, non bloqué par Render). Brevo ou Resend selon la clé définie.
    Ne lève jamais d'exception : un mail raté ne doit pas casser l'inscription."""
    sender_email = os.environ.get("MAIL_FROM", "").strip()
    sender_name = os.environ.get("MAIL_FROM_NAME", "ReviveFood")
    brevo_key = os.environ.get("BREVO_API_KEY")
    resend_key = os.environ.get("RESEND_API_KEY")
    if not sender_email or not (brevo_key or resend_key):
        print("Mail non configuré (MAIL_FROM + BREVO_API_KEY ou RESEND_API_KEY) — mail non envoyé")
        return False
    if brevo_key:
        url = "https://api.brevo.com/v3/smtp/email"
        headers = {"api-key": brevo_key, "accept": "application/json", "content-type": "application/json",
                   "User-Agent": "revivefood/1.0"}
        payload = {"sender": {"name": sender_name, "email": sender_email}, "to": [{"email": to}],
                   "subject": subject, "htmlContent": html, "textContent": text}
    else:
        url = "https://api.resend.com/emails"
        headers = {"Authorization": f"Bearer {resend_key}", "content-type": "application/json",
                   "User-Agent": "revivefood/1.0"}
        payload = {"from": f"{sender_name} <{sender_email}>", "to": [to],
                   "subject": subject, "html": html, "text": text}
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            return 200 <= r.status < 300
    except urllib.error.HTTPError as e:
        print(f"Erreur envoi mail : HTTP {e.code} {e.read().decode(errors='ignore')[:300]}")
        return False
    except Exception as e:
        print(f"Erreur envoi mail : {e}")
        return False

# Inscriptions en attente de confirmation : gardées UNIQUEMENT en mémoire du serveur (rien n'est écrit
# dans Supabase tant que le code n'est pas validé). Le mot de passe n'y figure que sous forme de hash bcrypt.
_pending_regs = {}
_pending_lock = threading.Lock()
PENDING_MAX = 2000

def _purge_pending():
    now = datetime.now()
    for u in [u for u, p in _pending_regs.items() if p["expires"] < now]:
        _pending_regs.pop(u, None)

def send_code_email(name, email, code):
    esc = lambda v: v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe_name = _clean_name(name) or "toi"
    subject = f"{code} — ton code de confirmation ReviveFood"
    text = (f"Salut {safe_name} !\n\nTon code de confirmation ReviveFood : {code}\n"
            "Il est valable 10 minutes. Saisis-le sur la page d'inscription pour accéder à ton compte.\n\n"
            "Si tu n'es pas à l'origine de cette inscription, ignore simplement ce message.")
    html = f"""<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px">
  <h2 style="color:#2e7d32">Bienvenue sur ReviveFood 🧊</h2>
  <p>Salut {esc(safe_name)} !</p>
  <p>Voici ton code de confirmation :</p>
  <p style="text-align:center;font-size:34px;letter-spacing:8px;font-weight:bold;margin:24px 0">{code}</p>
  <p>Saisis-le sur la page d'inscription (valable 10 minutes).</p>
  <p style="color:#777;font-size:12px">Si tu n'es pas à l'origine de cette inscription, ignore simplement ce message.</p>
</div>"""
    return send_email(email, subject, text, html)


def _mask_email(email):
    """p***@gmail.com : confirme à l'écran où le code est parti, sans afficher l'adresse entière."""
    local, _, domain = (email or "").partition("@")
    return (local[:1] + "***@" + domain) if domain else ""

def _canon_email(email):
    """Forme canonique d'une adresse : empêche de contourner la règle avec des alias
    (prenom+1@gmail.com, pre.nom@gmail.com, majuscules…)."""
    email = (email or "").strip().lower()
    local, _, domain = email.partition("@")
    if not domain:
        return email
    local = local.split("+", 1)[0]
    if domain in ("gmail.com", "googlemail.com"):
        local, domain = local.replace(".", ""), "gmail.com"
    return local + "@" + domain

def _email_in_use(email):
    """True si un compte (inscription classique OU Google) utilise déjà cette adresse.
    À appeler SANS tenir cache_lock."""
    target = _canon_email(email)
    with cache_lock:
        for uname, row in cache["users"].items():
            e = row.get("email") or (uname[len("google_"):] if uname.startswith("google_") else "")
            if e and _canon_email(e) == target:
                return True
    return False

EMAIL_TAKEN_MSG = "Cette adresse e-mail est déjà utilisée par un compte. Connecte-toi ou utilise une autre adresse."

RESEND_COOLDOWN = timedelta(seconds=60)   # délai minimal entre deux envois de code


# ─────────────────────────────────────────────
#  CRÉDITS IA
#  Comptes : 100 crédits à l'ouverture, +10 par jour (plafonné à 100).
#  Invités : 50 crédits liés à leur APPAREIL (identifiant aléatoire hashé), plafond 50,
#            avec un plafond global par adresse IP (hashée) pour limiter les abus.
#  Coûts : chat IA 1 · ticket de caisse 1 · génération de recettes 5.
# ─────────────────────────────────────────────
# --- CREDITS CORE START ---
def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except Exception:
        return default

CREDITS_USER_START = _env_int("CREDITS_USER_START", 100)
CREDITS_USER_MAX = _env_int("CREDITS_USER_MAX", 100)
CREDITS_GUEST_START = _env_int("CREDITS_GUEST_START", 50)
CREDITS_GUEST_MAX = _env_int("CREDITS_GUEST_MAX", 50)
CREDITS_DAILY = _env_int("CREDITS_DAILY", 10)
GUEST_DEVICES_PER_IP = max(1, _env_int("GUEST_DEVICES_PER_IP", 5))   # nb d'appareils invités « normaux » derrière une même IP (foyer, classe...)
COST_CHAT = _env_int("CREDIT_COST_CHAT", 1)
COST_RECIPE = _env_int("CREDIT_COST_RECIPE", 5)
COST_RECEIPT = _env_int("CREDIT_COST_RECEIPT", 1)
try:
    from zoneinfo import ZoneInfo
    _CREDITS_TZ = ZoneInfo("Europe/Paris")   # le « jour » change à minuit heure de Paris
except Exception:
    _CREDITS_TZ = timezone.utc
import ipaddress as _ipaddress

def _guest_hmac(label, value):
    secret = (os.environ.get("EMAIL_CODE_SECRET") or os.environ.get("DB_PASSWORD") or "dev").encode()
    return hmac.new(secret, (label + ":" + value).encode(), hashlib.sha256).hexdigest()[:32]

def _guest_ip_key():
    """Clé anonyme d'une adresse IP = hash (HMAC). En IPv6, on prend le préfixe /64
    (les 64 derniers bits changent à chaque « adresse temporaire » du téléphone/PC)."""
    ip = _client_ip()
    try:
        addr = _ipaddress.ip_address(ip)
        if addr.version == 6:
            ip = str(_ipaddress.ip_network(f"{ip}/64", strict=False).network_address)
    except Exception:
        pass
    return _guest_hmac("ip", ip)

_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9-]{16,64}$")

def _guest_device_key():
    """Clé anonyme d'un appareil = hash (HMAC) de l'identifiant aléatoire que le navigateur envoie
    dans X-Device-Id. Renvoie None si l'en-tête est absent ou invalide (on retombe alors sur l'IP)."""
    raw = (request.headers.get("X-Device-Id") or "").strip()
    if not _DEVICE_ID_RE.match(raw):
        return None
    return _guest_hmac("dev", raw)

def _credits_apply(owner, start, cap, cost=0, refund=False, daily=None):
    """Une seule transaction (ligne verrouillée) : crée le portefeuille si besoin, applique la recharge
    quotidienne (+CREDITS_DAILY par jour écoulé, jusqu'au plafond), puis débite / rembourse.
    Retourne (ok, solde, erreur) avec erreur dans {None, "db"}."""
    conn = None
    try:
        conn = get_db(); cur = conn.cursor()
        today = datetime.now(_CREDITS_TZ).date()
        cur.execute("INSERT INTO credits (owner,balance,last_refill) VALUES (%s,%s,%s) ON CONFLICT (owner) DO NOTHING",
                    (owner, start, today.isoformat()))
        cur.execute("SELECT balance, last_refill FROM credits WHERE owner = %s FOR UPDATE", (owner,))
        bal, last = cur.fetchone()
        try:
            days = (today - datetime.fromisoformat(last).date()).days
        except Exception:
            days = 0
        if days > 0:
            bal = max(bal, min(cap, bal + (CREDITS_DAILY if daily is None else daily) * days))
        ok = True
        if refund:
            bal = max(bal, min(cap, bal + cost))
        elif cost > 0:
            if bal >= cost:
                bal -= cost
            else:
                ok = False
        cur.execute("UPDATE credits SET balance = %s, last_refill = %s WHERE owner = %s", (bal, today.isoformat(), owner))
        conn.commit(); cur.close(); conn.close()
        return (ok, bal, None)
    except Exception as e:
        print(f"credits error: {e}")
        if conn:
            try: conn.rollback()
            except Exception: pass
            try: conn.close()
            except Exception: pass
        return (False, 0, "db")
# --- CREDITS CORE END ---

def _credit_owner():
    """(owner, solde_initial, plafond, est_invité). Compte connecté = son identifiant ; invité = son appareil
    (identifiant aléatoire hashé). L'adresse IP n'est plus utilisée : un invité sans identifiant valide
    (navigateur privé, script bloqué...) partage un compteur commun "anonyme", plutôt que d'être identifié
    par son IP. Ce choix retire la protection contre un vidage répété du stockage du navigateur."""
    user = get_user_by_token(_bearer_token())
    if user:
        return ("u:" + user["username"], CREDITS_USER_START, CREDITS_USER_MAX, False)
    dev = _guest_device_key()
    if dev:
        return ("gd:" + dev, CREDITS_GUEST_START, CREDITS_GUEST_MAX, True)
    return ("g:anonymous", CREDITS_GUEST_START, CREDITS_GUEST_MAX, True)

def _ip_ceiling():
    """Désactivé : plus de plafond par adresse IP (voir _credit_owner)."""
    return None

def _credits_error(err):
    return jsonify({"success": False, "error": "Crédits indisponibles, réessaie dans un instant"}), 503

def _run_with_credits(cost, core):
    """Débite `cost` crédits, exécute la requête IA, et rembourse si elle échoue."""
    owner, start, cap, _ = _credit_owner()
    ok, bal, err = _credits_apply(owner, start, cap, cost=cost)
    if err:
        return _credits_error(err)

    def _refund():
        _, b, _ = _credits_apply(owner, start, cap, cost=cost, refund=True)
        return b

    if not ok:
        return jsonify({"success": False, "insufficient_credits": True, "credits": bal, "cost": cost,
                        "error": f"Crédits insuffisants ({bal} restants, {cost} nécessaires). Tu gagnes {CREDITS_DAILY} crédits par jour."}), 402
    try:
        resp = make_response(core())
    except Exception:
        _refund()
        raise
    if resp.status_code >= 400:
        bal = _refund()
    if resp.is_json:
        data = resp.get_json(silent=True)
        if isinstance(data, dict):
            data["credits"] = bal
            resp.set_data(json.dumps(data))
    return resp

@app.route("/api/credits", methods=["GET"])
@limiter.limit("60 per minute")
def get_credits():
    owner, start, cap, is_guest = _credit_owner()
    ok, bal, err = _credits_apply(owner, start, cap)
    if err:
        return _credits_error(err)
    return jsonify({"success": True, "credits": bal, "max": cap, "daily": CREDITS_DAILY, "is_guest": is_guest,
                    "costs": {"chat": COST_CHAT, "recipe": COST_RECIPE, "receipt": COST_RECEIPT}})

# ─────────────────────────────────────────────
#  AUTH
# ─────────────────────────────────────────────

@app.route("/api/auth/register", methods=["POST"])
@limiter.limit("5 per minute")
@limiter.limit("20 per hour")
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
    name = _clean_name(name_raw)
    email = email_raw.strip().lower()
    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400
    if re.search(r"[\s<>\"'`\x00-\x1f\x7f]", username):
        return jsonify({"success": False, "error": "Identifiant invalide (espaces et caractères spéciaux interdits)"}), 400
    # Le préfixe "google_" est réservé aux comptes créés via Google (empêche de pré-créer le compte d'une victime)
    if username.startswith("google_"):
        return jsonify({"success": False, "error": "Identifiant invalide"}), 400
    if email and (len(email) > 254 or not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+", email)):
        return jsonify({"success": False, "error": "Adresse e-mail invalide"}), 400
    if len(username) > 50 or len(name) > 50:
        return jsonify({"success": False, "error": "Identifiant ou nom trop long (50 caractères maximum)"}), 400
    if len(password) < MIN_PASSWORD_LEN:
        return jsonify({"success": False, "error": f"Mot de passe trop court ({MIN_PASSWORD_LEN} caractères minimum)"}), 400
    if len(password) > 128:
        return jsonify({"success": False, "error": "Mot de passe trop long (128 caractères maximum)"}), 400
    with cache_lock:
        if username in cache["users"]:
            return jsonify({"success": False, "error": "Cet identifiant est déjà utilisé"}), 409
    if not email:
        return jsonify({"success": False, "error": "Adresse e-mail requise pour recevoir le code de confirmation"}), 400
    if _email_in_use(email):
        return jsonify({"success": False, "error": EMAIL_TAKEN_MSG}), 409
    pw_hash = hash_password(password)
    code = _new_code()
    # Rien n'est envoyé à la base de données ici : on garde l'inscription en mémoire jusqu'à la confirmation.
    with _pending_lock:
        _purge_pending()
        if len(_pending_regs) >= PENDING_MAX and username not in _pending_regs:
            return jsonify({"success": False, "error": "Trop d'inscriptions en cours, réessaie dans quelques minutes"}), 503
        _pending_regs[username] = {
            "name": name or username, "email": email, "pw_hash": pw_hash,
            "code_hash": _code_hash(username, code),
            "expires": datetime.now() + CODE_TTL, "attempts": 0, "last_sent": datetime.now(),
        }
    # Envoi synchrone : si le mail n'a pas pu partir (clé Brevo absente, adresse refusée…), on le dit
    # à l'utilisateur au lieu de lui faire attendre un code qui ne viendra jamais.
    if not send_code_email(name or username, email, code):
        with _pending_lock:
            _pending_regs.pop(username, None)
        return jsonify({"success": False, "error": "Impossible d'envoyer l'e-mail de confirmation. Vérifie l'adresse et réessaie."}), 503
    return jsonify({"success": True, "pending": True, "username": username, "email": _mask_email(email)})


@app.route("/api/auth/resend-code", methods=["POST"])
@limiter.limit("3 per minute")
@limiter.limit("10 per hour")
def resend_code():
    """Renvoie un nouveau code pour une inscription en attente (60 s minimum entre deux envois)."""
    data = request.get_json(silent=True)
    username = data.get("username") if isinstance(data, dict) else None
    if not isinstance(username, str) or not username.strip() or len(username) > 50:
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    username = username.strip().lower()
    with _pending_lock:
        _purge_pending()
        pend = _pending_regs.get(username)
        if not pend:
            return jsonify({"success": False, "error": "Inscription expirée, recommence l'inscription."}), 400
        if datetime.now() - pend.get("last_sent", datetime.min) < RESEND_COOLDOWN:
            return jsonify({"success": False, "error": "Patiente une minute avant de redemander un code."}), 429
        code = _new_code()
        pend.update({"code_hash": _code_hash(username, code), "expires": datetime.now() + CODE_TTL,
                     "attempts": 0, "last_sent": datetime.now()})
        name, email = pend["name"], pend["email"]
    if not send_code_email(name, email, code):
        return jsonify({"success": False, "error": "Impossible d'envoyer l'e-mail, réessaie dans un instant."}), 503
    return jsonify({"success": True, "email": _mask_email(email)})


@app.route("/api/auth/verify-code", methods=["POST"])
@limiter.limit("10 per minute")
@limiter.limit("40 per hour")
def verify_code():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    username = data.get("username")
    code = data.get("code")
    if not isinstance(username, str) or not isinstance(code, str):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    username = username.strip().lower()
    code = code.strip()
    if not username or len(username) > 50 or not re.fullmatch(r"\d{6}", code):
        return jsonify({"success": False, "error": "Code incorrect"}), 400
    with _pending_lock:
        _purge_pending()
        pend = _pending_regs.get(username)
        if not pend:
            return jsonify({"success": False, "error": "Code incorrect ou expiré"}), 400
        if not hmac.compare_digest(pend["code_hash"], _code_hash(username, code)):
            pend["attempts"] += 1
            if pend["attempts"] >= CODE_MAX_ATTEMPTS:
                _pending_regs.pop(username, None)
            return jsonify({"success": False, "error": "Code incorrect"}), 400
        pend = _pending_regs.pop(username)   # code bon : on consomme l'inscription (usage unique)
    if _email_in_use(pend["email"]):
        return jsonify({"success": False, "error": EMAIL_TAKEN_MSG}), 409
    with cache_lock:
        if username in cache["users"]:
            return jsonify({"success": False, "error": "Cet identifiant est déjà utilisé"}), 409
    # C'est SEULEMENT maintenant que le compte est écrit dans Supabase.
    user_id = str(uuid.uuid4())
    token = _new_token()
    now = datetime.now().isoformat()
    try:
        db_write([
            ("INSERT INTO users (id,username,name,email,password_hash,created_at,email_verified) VALUES (%s,%s,%s,%s,%s,%s,TRUE) ON CONFLICT DO NOTHING",
                (user_id, username, pend["name"], pend["email"], pend["pw_hash"], now)),
            ("INSERT INTO user_data (username) VALUES (%s) ON CONFLICT DO NOTHING", (username,)),
            ("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (_hash_token(token), username, now)),
        ])
    except Exception:
        with _pending_lock:   # la base est indisponible : on remet l'inscription pour permettre un nouvel essai
            pend["attempts"] = 0
            _pending_regs[username] = pend
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        cache["users"][username] = {"id": user_id, "username": username, "name": pend["name"],
                                    "email": pend["email"], "password_hash": pend["pw_hash"],
                                    "created_at": now, "email_verified": True}
        cache["sessions"][_hash_token(token)] = {"username": username, "created_at": now}
        cache["user_data"][username] = {"fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}}
        save_cache(cache)
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": pend["name"]}})


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit("5 per minute")
@limiter.limit("10 per hour", key_func=_login_username_key)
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
    if not user:
        verify_password(password, _DUMMY_HASH)  # même durée de réponse qu'un vrai échec
        return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401
    if not verify_password(password, user["password_hash"]):
        return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401
    token = _new_token()
    now = datetime.now().isoformat()
    try:
        db_write([("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                   (_hash_token(token), username, now))])
    except Exception:
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        cache["sessions"][_hash_token(token)] = {"username": username, "created_at": now}
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": user["name"]}})


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    token = _hash_token(_bearer_token())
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
@limiter.limit("10 per minute")
def google_auth():
    """Connexion / inscription via Google OAuth (access_token côté client)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400

    access_token = data.get("access_token", "")
    if not isinstance(access_token, str) or not access_token or len(access_token) > 4096:
        return jsonify({"success": False, "error": "Données invalides"}), 400

    # 1) Vérifie que le jeton a été émis pour NOTRE application (sinon n'importe quel jeton Google
    #    volé ou obtenu via un autre site permettrait de se connecter à n'importe quel compte).
    try:
        info_req = urllib.request.Request(
            "https://oauth2.googleapis.com/tokeninfo?access_token=" + urllib.parse.quote(access_token, safe="")
        )
        with urllib.request.urlopen(info_req, timeout=5) as resp:
            tokeninfo = json.loads(resp.read().decode())
        if not GOOGLE_CLIENT_ID or GOOGLE_CLIENT_ID not in (tokeninfo.get("aud"), tokeninfo.get("azp")):
            return jsonify({"success": False, "error": "Token Google invalide ou expiré"}), 401
    except Exception:
        return jsonify({"success": False, "error": "Token Google invalide ou expiré"}), 401

    # 2) Récupère le profil auprès de Google
    try:
        req = urllib.request.Request(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={"Authorization": "Bearer " + access_token}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            profile = json.loads(resp.read().decode())
    except Exception:
        return jsonify({"success": False, "error": "Token Google invalide ou expiré"}), 401

    # 3) L'e-mail doit venir de Google ET être vérifié (on n'accepte JAMAIS l'e-mail envoyé par le client)
    email = (profile.get("email") or "").strip().lower()
    if not email or len(email) > 254 or profile.get("email_verified") not in (True, "true"):
        return jsonify({"success": False, "error": "Email Google non vérifié"}), 400
    name = _clean_name(profile.get("name") or profile.get("given_name") or email.split("@")[0])[:50] or email.split("@")[0][:50]

    # Pas de troncature (deux e-mails longs partageant le même début auraient fusionné en un seul compte)
    username = "google_" + email

    with cache_lock:
        existing = cache["users"].get(username)

    if not existing and _email_in_use(email):
        return jsonify({"success": False, "error": "Cette adresse e-mail a déjà un compte ReviveFood : connecte-toi avec ton identifiant et ton mot de passe."}), 409

    if not existing and data.get("privacy_consent") is not True:
        return jsonify({"success": False, "consent_required": True,
                        "error": "Nouveau compte : coche la politique de confidentialité, puis clique de nouveau sur Google."}), 403

    if not existing:
        # Création automatique du compte Google
        user_id  = str(uuid.uuid4())
        token    = _new_token()
        now      = datetime.now().isoformat()
        pw_hash  = hash_password(secrets.token_urlsafe(32))  # mot de passe aléatoire, inutilisable
        try:
            db_write([
                ("INSERT INTO users (id,username,name,password_hash,created_at) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                    (user_id, username, name, pw_hash, now)),
                ("INSERT INTO user_data (username) VALUES (%s) ON CONFLICT DO NOTHING", (username,)),
                ("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                    (_hash_token(token), username, now)),
            ])
        except Exception:
            return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
        with cache_lock:
            cache["users"][username] = {"id": user_id, "username": username, "name": name,
                                        "password_hash": pw_hash, "created_at": now}
            cache["sessions"][_hash_token(token)] = {"username": username, "created_at": now}
            cache["user_data"][username] = {"fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}}
    else:
        # Connexion au compte Google existant
        token = _new_token()
        now   = datetime.now().isoformat()
        name  = existing.get("name") or name
        try:
            db_write([("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                       (_hash_token(token), username, now))])
        except Exception:
            return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
        with cache_lock:
            cache["sessions"][_hash_token(token)] = {"username": username, "created_at": now}

    return jsonify({"success": True, "token": token, "user": {"email": username, "name": name}})

@app.route("/api/auth/me", methods=["GET"])
def me():
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    return jsonify({"success": True, "user": {"email": user["username"], "name": user["name"],
                                              "theme": user.get("theme") or "dark"}})


@app.route("/api/auth/theme", methods=["POST"])
@limiter.limit("30 per minute")
def set_theme():
    """Enregistre le thème (clair/sombre) du compte en base de données."""
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    data = request.get_json(silent=True)
    theme = data.get("theme") if isinstance(data, dict) else None
    if theme not in ("light", "dark"):
        return jsonify({"success": False, "error": "Thème invalide"}), 400
    username = user["username"]
    try:
        db_write([("UPDATE users SET theme = %s WHERE username = %s", (theme, username))])
    except Exception:
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    with cache_lock:
        if username in cache["users"]:
            cache["users"][username]["theme"] = theme
    return jsonify({"success": True, "theme": theme})


@app.route("/api/auth/change-password", methods=["POST"])
@limiter.limit("5 per minute")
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
    if len(new) < MIN_PASSWORD_LEN:
        return jsonify({"success": False, "error": f"Nouveau mot de passe trop court ({MIN_PASSWORD_LEN} caractères minimum)"}), 400
    if len(new) > 128:
        return jsonify({"success": False, "error": "Nouveau mot de passe trop long (128 caractères maximum)"}), 400
    username = user["username"]
    new_hash = hash_password(new)
    now = datetime.now().isoformat()
    new_token = _new_token()
    try:
        db_write([
            ("UPDATE users SET password_hash = %s WHERE username = %s", (new_hash, username)),
            ("DELETE FROM sessions WHERE username = %s", (username,)),
            ("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (_hash_token(new_token), username, now)),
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
        cache["sessions"][_hash_token(new_token)] = {"username": username, "created_at": now}
        save_cache(cache)
    return jsonify({"success": True, "token": new_token})


@app.route("/api/auth/account", methods=["DELETE"])
@limiter.limit("5 per minute")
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
        cur.execute("DELETE FROM garden WHERE username = %s", (username,))
        cur.execute("DELETE FROM shared_recipes WHERE author = %s", (username,))
        # Dissocie les preuves de consentement cookies du compte (la preuve anonyme est conservée)
        cur.execute("UPDATE cookie_consents SET username = NULL WHERE username = %s", (username,))
        cur.execute("DELETE FROM sessions WHERE username = %s", (username,))
        cur.execute("DELETE FROM credits WHERE owner = %s", ("u:" + username,))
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
    user_agent = (request.headers.get("User-Agent") or "")[:200]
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
@limiter.limit("60 per minute")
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
    if len(payload) > 1_000_000:  # 1 Mo max par clé (anti-pollution / DoS)
        return jsonify({"success": False, "error": "Données trop volumineuses"}), 413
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
#  JARDIN : sauvegarde, total collectif et défi entre amis
# ─────────────────────────────────────────────

def _clean_log(log):
    out, per_day = [], {}
    for e in (log if isinstance(log, list) else [])[:300]:
        if isinstance(e, dict) and e.get("t") in ("eaten", "thrown") and isinstance(e.get("d"), str):
            day = (e["t"], e["d"][:10])
            per_day[day] = per_day.get(day, 0) + 1
            if e["t"] == "eaten" and per_day[day] > 8:   # anti-triche : 8 produits sauvés par jour maximum
                continue
            out.append({"d": e["d"][:30], "t": e["t"], "n": str(e.get("n", ""))[:60]})
    return out

@app.route("/api/garden", methods=["POST"])
@limiter.limit("30 per minute")
def garden_sync():
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"success": False, "error": "Requête invalide"}), 400
    username = user["username"]
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT log, pseudo, grp FROM garden WHERE username = %s", (username,))
        row = cur.fetchone()
        old_log, pseudo, grp = (json.loads(row[0] or "[]"), row[1], row[2]) if row else ([], None, None)
        # Fusion appareil + serveur, sans doublon
        merged = {(e["d"], e["n"]): e for e in _clean_log(old_log) + _clean_log(body.get("log"))}
        log = sorted(merged.values(), key=lambda e: e["d"], reverse=True)[:300]
        if body.get("leave") is True:
            pseudo, grp = None, None
        elif body.get("group") is not None:
            code = str(body.get("group"))
            name = re.sub(r"[^\w \-]", "", str(body.get("pseudo", ""))).strip()[:20]
            if not re.fullmatch(r"[A-Z0-9]{8}", code) or not name:
                return jsonify({"success": False, "error": "Code ou pseudo invalide"}), 400
            pseudo, grp = name, code
        cur.execute(
            "INSERT INTO garden (username, log, pseudo, grp) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (username) DO UPDATE SET log = EXCLUDED.log, pseudo = EXCLUDED.pseudo, grp = EXCLUDED.grp",
            (username, json.dumps(log), pseudo, grp))
        since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()[:19]
        total, ranking = 0, []
        cur.execute("SELECT username, log, pseudo, grp FROM garden")
        for name, raw, nick, g in cur.fetchall():
            eaten = [e for e in json.loads(raw or "[]") if e["t"] == "eaten"]
            total += len(eaten)
            if grp and g == grp:
                ranking.append({"pseudo": nick, "week": sum(e["d"] >= since for e in eaten), "me": name == username})
        conn.commit()
        ranking.sort(key=lambda r: r["week"], reverse=True)
        return jsonify({"success": True, "log": log, "total": total, "group": grp, "ranking": ranking[:30]})
    except Exception as e:
        print(f"garden error: {e}")
        return jsonify({"success": False, "error": "Base de données indisponible, réessaie"}), 503
    finally:
        if conn:
            conn.close()

# ─────────────────────────────────────────────
#  SCAN
# ─────────────────────────────────────────────

@app.route("/api/scan/<barcode>", methods=["GET"])
@limiter.limit("30 per minute")
def scan_product(barcode):
    if not _BARCODE_RE.match(barcode or ""):
        return jsonify({"success": False, "error": "Code-barres invalide"}), 400
    product = get_product_info(barcode)
    if product:
        return jsonify({"success": True, "product": product})
    return jsonify({"success": False, "error": "Produit non trouvé"}), 404


@app.route("/api/scan/image", methods=["POST"])
@limiter.limit("10 per minute")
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
        # Anti "bombe de décompression" : on vérifie les dimensions avant de décoder l'image en mémoire
        from PIL import Image
        with Image.open(io.BytesIO(img_bytes)) as _im:
            if _im.width * _im.height > 25_000_000:
                return jsonify({"success": False, "error": "Image trop grande"}), 413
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
import json as _json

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
        "Contenu: " + text[:6000]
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

# ─────────────────────────────────────────────
#  PARTAGE DE RECETTE PAR CODE
#  POST /api/share  (connecté)  -> crée (ou réutilise) un code pour une recette
#  GET  /api/share/<code>       -> lit la recette (public : le code, long et aléatoire, fait office de secret)
# ─────────────────────────────────────────────
_SHARE_CODE_RE = re.compile(r"^[A-Z0-9]{8}$")

def _share_clean_recipe(raw):
    """Reconstruit une recette propre depuis l'entrée du client : champs autorisés uniquement, tailles bornées."""
    if not isinstance(raw, dict):
        return None
    def txt(v, n):
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            v = str(v)
        return _clean_name(v if isinstance(v, str) else "")[:n]
    name = txt(raw.get("name"), 200)
    if not name:
        return None
    ings = []
    raw_ings = raw.get("ingredients")
    if isinstance(raw_ings, list):
        for it in raw_ings[:60]:
            if isinstance(it, str):
                n, q = txt(it, 120), ""
            elif isinstance(it, dict):
                n, q = txt(it.get("name"), 120), txt(it.get("quantity"), 60)
            else:
                continue
            if n:
                ings.append({"name": n, "quantity": q})
    steps = []
    raw_steps = raw.get("steps")
    if isinstance(raw_steps, list):
        for st in raw_steps[:40]:
            s = txt(st, 1000)
            if s:
                steps.append(s)
    return {
        "name": name,
        "emoji": txt(raw.get("emoji"), 8) or "🍳",
        "description": txt(raw.get("description"), 2000),
        "time": txt(raw.get("time"), 40),
        "difficulty": txt(raw.get("difficulty"), 40),
        "category": txt(raw.get("category"), 40),
        "ingredients": ings,
        "steps": steps,
    }

@app.route("/api/share", methods=["POST"])
@limiter.limit("20 per hour")
def create_share():
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    body = request.get_json(silent=True)
    recipe = _share_clean_recipe(body.get("recipe") if isinstance(body, dict) else None)
    if recipe is None:
        return jsonify({"success": False, "error": "Recette invalide"}), 400
    text = recipe["name"] + " " + recipe["description"] + " " + " ".join(recipe["steps"])
    ok_mod, reason_mod = moderate_content(text, "recette")
    if not ok_mod:
        return jsonify({"success": False, "error": "Recette refusée par la modération : " + (reason_mod or "contenu inapproprié")}), 400
    recipe_json = json.dumps(recipe, ensure_ascii=False)
    rhash = hashlib.sha256(json.dumps(recipe, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    now = datetime.now(timezone.utc)
    expires = (now + timedelta(days=SHARE_TTL_DAYS)).isoformat()
    try:
        conn = get_db(); cur = conn.cursor()
        # Même recette déjà partagée par cet utilisateur et encore valide : on garde le même code (et on le prolonge)
        cur.execute("SELECT code FROM shared_recipes WHERE author = %s AND recipe_hash = %s AND expires_at > %s LIMIT 1",
                    (user["username"], rhash, now.isoformat()))
        row = cur.fetchone()
        if row:
            code = row[0]
            cur.execute("UPDATE shared_recipes SET expires_at = %s WHERE code = %s", (expires, code))
        else:
            code = None
            for _ in range(5):
                candidate = "".join(secrets.choice(SHARE_CODE_ALPHABET) for _ in range(SHARE_CODE_LEN))
                cur.execute("SELECT 1 FROM shared_recipes WHERE code = %s", (candidate,))
                if not cur.fetchone():
                    code = candidate
                    break
            if not code:
                raise RuntimeError("impossible de générer un code unique")
            cur.execute(
                "INSERT INTO shared_recipes (code, author, recipe, recipe_hash, created_at, expires_at) VALUES (%s,%s,%s,%s,%s,%s)",
                (code, user["username"], recipe_json, rhash, now.isoformat(), expires))
        cur.execute("DELETE FROM shared_recipes WHERE expires_at < %s", (now.isoformat(),))   # purge des codes expirés
        conn.commit(); cur.close(); conn.close()
    except Exception as e:
        print(f"share create error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur, réessaie"}), 500
    return jsonify({"success": True, "code": code, "expires_days": SHARE_TTL_DAYS})

@app.route("/api/share/<code>", methods=["GET"])
@limiter.limit("30 per minute")
def get_share(code):
    code = re.sub(r"[\s-]", "", (code or "")).upper()
    if not _SHARE_CODE_RE.match(code):
        return jsonify({"success": False, "error": "Code invalide"}), 400
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT recipe, expires_at FROM shared_recipes WHERE code = %s", (code,))
        row = cur.fetchone()
        cur.close(); conn.close()
    except Exception as e:
        print(f"share read error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur, réessaie"}), 500
    if not row or row[1] < datetime.now(timezone.utc).isoformat():
        return jsonify({"success": False, "error": "Code introuvable ou expiré"}), 404
    try:
        recipe = json.loads(row[0])
    except Exception:
        return jsonify({"success": False, "error": "Recette illisible"}), 500
    return jsonify({"success": True, "recipe": recipe})


@app.route("/api/community", methods=["GET"])
@limiter.limit("60 per minute")
def get_community():
    me_user = get_user_by_token(_bearer_token())
    me = me_user["username"] if me_user else None
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT * FROM community_recipes ORDER BY created_at DESC")
        rows = dict_rows(cur, cur.fetchall())
        cur.close(); conn.close()
        result = []
        for r in rows:
            # RGPD : les identifiants (= e-mail pour les comptes Google) des AUTRES utilisateurs
            # ne sont jamais exposés publiquement ; seul le sien reste lisible pour que l'interface fonctionne.
            likes = [_mask_user(l, me) for l in json.loads(r["likes"] or "[]")]
            comments = []
            for c in json.loads(r["comments"] or "[]"):
                c = dict(c)
                c["author"] = _mask_user(c.get("author") or "", me)
                comments.append(c)
            result.append({
                "id": r["id"], "author": _mask_user(r["author"], me), "author_name": r["author_name"],
                "recipe": json.loads(r["recipe"]),
                "likes": likes,
                "comments": comments,
                "created_at": r["created_at"]
            })
        return jsonify({"success": True, "recipes": result})
    except Exception as e:
        print(f"community endpoint error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500


@app.route("/api/community", methods=["POST"])
@limiter.limit("5 per minute")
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
        if len(json.dumps(recipe)) > 50_000:
            return jsonify({"success": False, "error": "Recette trop longue"}), 400
        # Seuls les champs prévus sont enregistrés, et tout le texte publié est modéré
        recipe = _share_clean_recipe(recipe)
        if recipe is None:
            return jsonify({"success": False, "error": "Recette invalide"}), 400
        recipe_text = " ".join([recipe["name"], *[i["name"] for i in recipe["ingredients"]],
                                recipe["description"], *recipe["steps"]])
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
@limiter.limit("60 per minute")
def like_community(recipe_id):
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT likes FROM community_recipes WHERE id = %s FOR UPDATE", (recipe_id,))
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
        return jsonify({"success": True, "likes": [_mask_user(l, user["username"]) for l in likes]})
    except Exception as e:
        print(f"community endpoint error: {e}")
        return jsonify({"success": False, "error": "Erreur serveur"}), 500


@app.route("/api/community/<recipe_id>/comment", methods=["POST"])
@limiter.limit("10 per minute")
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
        cur.execute("SELECT comments FROM community_recipes WHERE id = %s FOR UPDATE", (recipe_id,))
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
@limiter.limit("30 per minute")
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
@limiter.limit("30 per minute")
def delete_comment(recipe_id, comment_id):
    """Suppression d'un commentaire par son auteur (RGPD art. 17)."""
    user = get_user_by_token(_bearer_token())
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT comments FROM community_recipes WHERE id = %s FOR UPDATE", (recipe_id,))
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
from urllib.error import HTTPError as _HTTPError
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
#  VOIX DE L'ASSISTANT (Fish Audio)
#  La clé reste sur le serveur : variable FISH_API_KEY sur Render.
# ─────────────────────────────────────────────
@app.route("/api/tts", methods=["POST"])
@limiter.limit(_ai_rate_limit)
def text_to_speech():
    key = os.environ.get("FISH_API_KEY")
    if not key:
        return jsonify({"success": False, "error": "Voix non configurée"}), 503
    data = request.get_json(silent=True)
    text = data.get("text") if isinstance(data, dict) else None
    if not isinstance(text, str) or not text.strip() or len(text) > 800:
        return jsonify({"success": False, "error": "Texte invalide"}), 400

    payload = {"text": text.strip(), "format": "mp3", "latency": "balanced"}
    voice = os.environ.get("FISH_VOICE_ID")   # facultatif : voix choisie sur fish.audio
    if voice:
        payload["reference_id"] = voice
    model = os.environ.get("FISH_MODEL", "s3-pro-free")
    req = urllib.request.Request(
        "https://api.fish.audio/v1/tts",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json",
                 # attention à l'orthographe : un nom inconnu est facturé comme le modèle payant
                 "model": model},
        method="POST")
    started = time.monotonic()
    chars = len(text.strip())
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            audio = resp.read()
        elapsed = time.monotonic() - started
        print(f"Fish Audio OK : {chars} car., modèle {model}, {elapsed:.1f}s, "
              f"{len(audio)} octets reçus (code {resp.status})")
    except urllib.error.HTTPError as e:
        elapsed = time.monotonic() - started
        detail = e.read(500).decode("utf-8", "replace")
        print(f"Fish Audio : erreur HTTP {e.code} après {elapsed:.1f}s pour {chars} car. "
              f"(modèle {model}) — réponse : {detail}")
        return jsonify({"success": False, "error": "Voix indisponible"}), 502
    except urllib.error.URLError as e:
        elapsed = time.monotonic() - started
        # Un urllib.error.URLError qui encapsule un socket.timeout veut dire que Fish Audio
        # n'a simplement rien renvoyé avant la limite de 25 s (texte trop long, service surchargé...).
        print(f"Fish Audio : pas de réponse après {elapsed:.1f}s (délai dépassé) pour {chars} car. "
              f"(modèle {model}) — {type(e.reason).__name__} : {e.reason}")
        return jsonify({"success": False, "error": "Voix indisponible"}), 502
    except Exception as e:
        elapsed = time.monotonic() - started
        print(f"Fish Audio : échec inattendu après {elapsed:.1f}s pour {chars} car. "
              f"(modèle {model}) — {type(e).__name__} : {e}")
        return jsonify({"success": False, "error": "Voix indisponible"}), 502
    out = make_response(audio)
    out.headers["Content-Type"] = "audio/mpeg"
    return out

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
    return _run_with_credits(COST_RECEIPT, _scan_receipt_core)

RECEIPT_MAX_IMAGES = 3   # limite des images par requête du modèle de vision

def _scan_receipt_core():
    """Analyse une photo de ticket de caisse via Groq Vision et renvoie
    la liste des produits détectés (pour ajout en masse au frigo)."""
    if not _GROQ_KEYS:
        return jsonify({"success": False, "error": "Scan de ticket indisponible (IA non configurée)"}), 503

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"success": False, "error": "Image manquante"}), 400

    # Une seule image ("image") ou plusieurs images successives du même ticket ("images", scan en direct).
    images = body.get("images")
    if images is None and isinstance(body.get("image"), str):
        images = [body["image"]]
    if not isinstance(images, list) or not (1 <= len(images) <= RECEIPT_MAX_IMAGES) \
            or not all(isinstance(i, str) and i for i in images):
        return jsonify({"success": False, "error": "Image manquante"}), 400

    image_parts = []
    for image_b64 in images:
        if len(image_b64) > 3_500_000:  # ~2,6 Mo binaire après base64, par image
            return jsonify({"success": False, "error": "Image trop volumineuse"}), 413
        # Accepte un data URL ("data:image/jpeg;base64,...") ou du base64 brut
        mime_type = "image/jpeg"
        if image_b64.startswith("data:"):
            try:
                header, image_b64 = image_b64.split(",", 1)
                mime_type = header.split(":")[1].split(";")[0] or mime_type
            except Exception:
                pass
        if mime_type not in ("image/jpeg", "image/png", "image/webp"):
            mime_type = "image/jpeg"
        if not re.fullmatch(r"[A-Za-z0-9+/=\s_-]+", image_b64):
            return jsonify({"success": False, "error": "Image invalide"}), 400
        image_parts.append({"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}})

    today_str = datetime.utcnow().strftime("%Y-%m-%d")
    receipt_prompt = _RECEIPT_PROMPT + f"\nDate du jour (si aucune date n'est lisible sur le ticket) : {today_str}."
    if len(image_parts) > 1:
        receipt_prompt += (f"\nIMPORTANT : tu reçois {len(image_parts)} images successives d'UN SEUL ET MÊME ticket, prises pendant que "
                           "la caméra descend le long du ticket. Les images se chevauchent : une même ligne peut apparaître sur "
                           "plusieurs images, ne la compte qu'UNE SEULE fois. Ne répète un produit que si le ticket indique "
                           "clairement une quantité de 2 ou plus. Ignore les images floues ou sans produits.")

    groq_payload = {
        # Modèle de vision : modifiable sur Render sans toucher au code quand Groq en retire un
        "model": os.environ.get("GROQ_VISION_MODEL", "qwen/qwen3.8-27b"),
        "reasoning_effort": "none",
        "messages": [{
            "role": "user",
            "content": [{"type": "text", "text": receipt_prompt}] + image_parts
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
                    "User-Agent": "Mozilla/5.0 (compatible; ReviveFood/1.0)",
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

        except _HTTPError as e:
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
    b = request.get_json(silent=True)
    provider = str(b.get("provider", "groq")).lower() if isinstance(b, dict) else "groq"
    mt = b.get("max_tokens") if isinstance(b, dict) else None
    # Génération de recettes (provider groq ou longue réponse) = COST_RECIPE ; chat IA = COST_CHAT
    is_recipe = provider != "gemini" or (isinstance(mt, int) and mt > 2048)
    return _run_with_credits(COST_RECIPE if is_recipe else COST_CHAT, _groq_proxy_core)

def _groq_proxy_core():
    """Proxy IA (compatible OpenAI) : Groq par défaut (recettes, etc.),
    ou Gemini si le frontend envoie explicitement {"provider": "gemini"} (chat textuel).
    Accessible aux invités, mais rate-limité par IP (plus strict si non connecté)."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not body:
        return jsonify({"error": "Corps JSON manquant"}), 400

    # Choix du provider demandé par le frontend. Par défaut : Groq.
    provider = str(body.get("provider", "groq")).lower()

    # Sécurité : on n'autorise que les champs légitimes
    allowed_fields = {"model", "messages", "temperature", "max_tokens", "stream",
                      "top_p", "stop", "response_format"}
    filtered = {k: v for k, v in body.items() if k in allowed_fields}
    if "messages" not in filtered:
        return jsonify({"error": "Champ 'messages' requis"}), 400

    # Validation côté serveur (anti-abus de nos quotas IA et anti-DoS)
    msgs = filtered["messages"]
    if (not isinstance(msgs, list) or not msgs or len(msgs) > 40
            or not all(isinstance(m, dict) for m in msgs)
            or sum(len(str(m.get("content", ""))) for m in msgs) > 40_000):
        return jsonify({"error": "Messages invalides ou trop longs"}), 400
    # Modèle : liste blanche (le client ne choisit pas un modèle plus cher). Valeur par défaut = celle du site.
    _ALLOWED_MODELS = {"openai/gpt-oss-20b"}
    if filtered.get("model") not in _ALLOWED_MODELS:
        filtered["model"] = "openai/gpt-oss-20b"
    mt = filtered.get("max_tokens")
    filtered["max_tokens"] = min(mt, 8192) if isinstance(mt, int) and mt > 0 else 2048
    filtered.pop("stream", None)  # le frontend n'utilise pas le streaming et la réponse est relayée en bloc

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
            except _HTTPError as e:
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
                    "User-Agent": "Mozilla/5.0 (compatible; ReviveFood/1.0)",
                },
                method="POST",
            )
            with _url_req.urlopen(req, timeout=30) as resp:
                data = _json_mod.loads(resp.read().decode("utf-8"))
                return jsonify(data)
        except _HTTPError as e:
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
            return jsonify({"error": "Service IA indisponible"}), 502
        except Exception as e:
            print(f"[Groq] clé {(_groq_key_index % len(_GROQ_KEYS)) + 1}: {str(e)}")
            _rotate_groq_key(str(e))

    return jsonify({"error": "Service IA temporairement indisponible"}), 503

# ─────────────────────────────────────────────
#  HEALTH
# ─────────────────────────────────────────────

@app.route("/api/health", methods=["GET"])
def health():
    # Ne divulgue plus le nombre d'utilisateurs / de sessions (information interne)
    return jsonify({"status": "ok"})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import os
import hashlib
import uuid
from datetime import datetime
import pg8000
import threading

app = Flask(__name__)
CORS(app)

# ─────────────────────────────────────────────
#  CACHE LOCAL (fichier JSON sur Railway)
#  Rempli depuis Supabase au démarrage,
#  remis à zéro à chaque redémarrage.
# ─────────────────────────────────────────────

CACHE_FILE = "cache.json"
cache_lock = threading.Lock()

EMPTY_CACHE = {
    "users": {},       # username → {id, username, name, password_hash, created_at}
    "sessions": {},    # token    → username
    "user_data": {}    # username → {fridge_items, shopping_list, recipes, settings}
}

def load_cache():
    """Charge le cache depuis le fichier local (repart vide si absent)."""
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return json.loads(json.dumps(EMPTY_CACHE))

def save_cache(cache):
    """Écrit le cache sur disque."""
    with open(CACHE_FILE, "w") as f:
        json.dump(cache, f)

# Cache global chargé en mémoire
cache = load_cache()

# ─────────────────────────────────────────────
#  CONNEXION SUPABASE
# ─────────────────────────────────────────────

def get_db():
    return pg8000.connect(
        host="aws-1-eu-west-1.pooler.supabase.com",
        port=6543,
        database="postgres",
        user="postgres.ahzzvqbtmpsffztrdczt",
        password="Frigo$2024#Kx9mP",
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
#  INIT : création des tables + remplissage cache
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
    conn.commit()

    # ── Remplissage du cache depuis Supabase ──
    global cache
    with cache_lock:
        cache = json.loads(json.dumps(EMPTY_CACHE))

        cur.execute("SELECT * FROM users")
        for row in dict_rows(cur, cur.fetchall()):
            cache["users"][row["username"]] = row

        cur.execute("SELECT * FROM sessions")
        for row in dict_rows(cur, cur.fetchall()):
            cache["sessions"][row["token"]] = row["username"]

        cur.execute("SELECT * FROM user_data")
        for row in dict_rows(cur, cur.fetchall()):
            cache["user_data"][row["username"]] = {
                "fridge_items": json.loads(row["fridge_items"] or "[]"),
                "shopping_list": json.loads(row["shopping_list"] or "[]"),
                "recipes":       json.loads(row["recipes"] or "[]"),
                "settings":      json.loads(row["settings"] or "{}")
            }

        save_cache(cache)

    cur.close()
    conn.close()
    print(f"DB initialized — {len(cache['users'])} users chargés dans le cache")

try:
    init_db()
except Exception as e:
    print(f"DB init error: {e}")

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def get_user_by_token(token):
    with cache_lock:
        username = cache["sessions"].get(token)
        if not username:
            return None
        return cache["users"].get(username)

def supabase_write(fn):
    """Lance fn() dans un thread pour ne pas bloquer la réponse."""
    t = threading.Thread(target=fn, daemon=True)
    t.start()

# ─────────────────────────────────────────────
#  PRODUITS
# ─────────────────────────────────────────────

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
    data = request.json
    username = (data.get("username") or data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    name = (data.get("name") or "").strip()

    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400
    if len(password) < 4:
        return jsonify({"success": False, "error": "Mot de passe trop court (4 caractères minimum)"}), 400

    with cache_lock:
        if username in cache["users"]:
            return jsonify({"success": False, "error": "Cet identifiant est déjà utilisé"}), 409

        user_id = str(uuid.uuid4())
        token = str(uuid.uuid4())
        now = datetime.now().isoformat()
        user = {
            "id": user_id, "username": username,
            "name": name or username,
            "password_hash": hash_password(password),
            "created_at": now
        }
        cache["users"][username] = user
        cache["sessions"][token] = username
        cache["user_data"][username] = {
            "fridge_items": [], "shopping_list": [],
            "recipes": [], "settings": {}
        }
        save_cache(cache)

    # Écriture Supabase en arrière-plan
    def write_to_supabase():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute(
                "INSERT INTO users (id, username, name, password_hash, created_at) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (user_id, username, name or username, hash_password(password), now))
            cur.execute(
                "INSERT INTO user_data (username) VALUES (%s) ON CONFLICT DO NOTHING", (username,))
            cur.execute(
                "INSERT INTO sessions (token, username, created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (token, username, now))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase register error: {e}")

    supabase_write(write_to_supabase)
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": name or username}})


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.json
    username = (data.get("username") or data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400

    with cache_lock:
        user = cache["users"].get(username)
        if not user or user["password_hash"] != hash_password(password):
            return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401

        token = str(uuid.uuid4())
        cache["sessions"][token] = username
        save_cache(cache)

    def write_to_supabase():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute(
                "INSERT INTO sessions (token, username, created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (token, username, datetime.now().isoformat()))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase login error: {e}")

    supabase_write(write_to_supabase)
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": user["name"]}})


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    with cache_lock:
        cache["sessions"].pop(token, None)
        save_cache(cache)

    def write_to_supabase():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute("DELETE FROM sessions WHERE token = %s", (token,))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase logout error: {e}")

    supabase_write(write_to_supabase)
    return jsonify({"success": True})


@app.route("/api/auth/me", methods=["GET"])
def me():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    return jsonify({"success": True, "user": {"email": user["username"], "name": user["name"]}})

# ─────────────────────────────────────────────
#  USER DATA (frigo, courses, recettes, réglages)
# ─────────────────────────────────────────────

@app.route("/api/userdata/<key>", methods=["GET"])
def get_userdata(key):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401

    allowed = ["fridge_items", "shopping_list", "recipes", "settings"]
    if key not in allowed:
        return jsonify({"success": False, "error": "Clé non autorisée"}), 400

    with cache_lock:
        udata = cache["user_data"].get(user["username"], {})
        default = {} if key == "settings" else []
        value = udata.get(key, default)

    return jsonify({"success": True, "data": value})


@app.route("/api/userdata/<key>", methods=["POST"])
def set_userdata(key):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401

    allowed = ["fridge_items", "shopping_list", "recipes", "settings"]
    if key not in allowed:
        return jsonify({"success": False, "error": "Clé non autorisée"}), 400

    new_data = request.json.get("data")
    username = user["username"]

    with cache_lock:
        if username not in cache["user_data"]:
            cache["user_data"][username] = {
                "fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}
            }
        cache["user_data"][username][key] = new_data
        save_cache(cache)

    def write_to_supabase():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute(
                f"INSERT INTO user_data (username, {key}) VALUES (%s, %s) ON CONFLICT (username) DO UPDATE SET {key} = %s",
                (username, json.dumps(new_data), json.dumps(new_data)))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase userdata error: {e}")

    supabase_write(write_to_supabase)
    return jsonify({"success": True})

# ─────────────────────────────────────────────
#  SCAN
# ─────────────────────────────────────────────

@app.route("/api/scan/<barcode>", methods=["GET"])
def scan_product(barcode):
    product = get_product_info(barcode)
    if product:
        return jsonify({"success": True, "product": product})
    return jsonify({"success": False, "error": "Produit non trouvé"}), 404


@app.route("/api/scan/image", methods=["POST"])
def scan_image():
    try:
        import cv2, numpy as np, base64
        data = request.json
        image_data = data.get("image", "")
        if "," in image_data:
            image_data = image_data.split(",")[1]
        img_bytes = base64.b64decode(image_data)
        img_array = np.frombuffer(img_bytes, dtype=np.uint8)
        img = cv2.imdecode(img_array, cv2.IMREAD_COLOR)
        if img is None:
            return jsonify({"success": False, "error": "Image invalide"}), 400
        detector = cv2.barcode.BarcodeDetector()
        ok, decoded, _, _ = detector.detectAndDecodeWithType(img)
        if ok and decoded and decoded[0]:
            product = get_product_info(decoded[0])
            return jsonify({"success": True, "barcode": decoded[0], "product": product})
        gray = cv2.equalizeHist(cv2.cvtColor(img, cv2.COLOR_BGR2GRAY))
        ok2, decoded2, _, _ = detector.detectAndDecodeWithType(cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR))
        if ok2 and decoded2 and decoded2[0]:
            product = get_product_info(decoded2[0])
            return jsonify({"success": True, "barcode": decoded2[0], "product": product})
        return jsonify({"success": False, "error": "Aucun code-barres détecté"}), 404
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

# ─────────────────────────────────────────────
#  HEALTH
# ─────────────────────────────────────────────

@app.route("/api/health", methods=["GET"])
def health():
    with cache_lock:
        nb_users = len(cache["users"])
        nb_sessions = len(cache["sessions"])
    return jsonify({
        "status": "ok",
        "cache": {"users": nb_users, "sessions": nb_sessions},
        "timestamp": datetime.now().isoformat()
    })

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import os
import uuid
from datetime import datetime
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
CORS(app, origins=_ALLOWED_ORIGINS)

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
    threading.Thread(target=fn, daemon=True).start()

# ─────────────────────────────────────────────
#  INIT DB
# ─────────────────────────────────────────────

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
            name TEXT, password_hash TEXT NOT NULL, created_at TEXT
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
    conn.commit()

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

    cur.close(); conn.close()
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

def get_user_by_token(token):
    with cache_lock:
        username = cache["sessions"].get(token)
        if not username:
            return None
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
        user = {"id": user_id, "username": username, "name": name or username,
                "password_hash": hash_password(password), "created_at": now}
        cache["users"][username] = user
        cache["sessions"][token] = username
        cache["user_data"][username] = {"fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}}
        save_cache(cache)
    def write():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute("INSERT INTO users (id,username,name,password_hash,created_at) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (user_id, username, name or username, hash_password(password), now))
            cur.execute("INSERT INTO user_data (username) VALUES (%s) ON CONFLICT DO NOTHING", (username,))
            cur.execute("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (token, username, now))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase register error: {e}")
    supabase_write(write)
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
        if not user or not verify_password(password, user["password_hash"]):
            return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401
        token = str(uuid.uuid4())
        cache["sessions"][token] = username
        save_cache(cache)
    def write():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute("INSERT INTO sessions (token,username,created_at) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (token, username, datetime.now().isoformat()))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase login error: {e}")
    supabase_write(write)
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": user["name"]}})


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    with cache_lock:
        cache["sessions"].pop(token, None)
        save_cache(cache)
    def write():
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute("DELETE FROM sessions WHERE token = %s", (token,))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase logout error: {e}")
    supabase_write(write)
    return jsonify({"success": True})


@app.route("/api/auth/me", methods=["GET"])
def me():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    return jsonify({"success": True, "user": {"email": user["username"], "name": user["name"]}})

# ─────────────────────────────────────────────
#  USER DATA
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
        value = udata.get(key, {} if key == "settings" else [])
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
            cache["user_data"][username] = {"fridge_items": [], "shopping_list": [], "recipes": [], "settings": {}}
        cache["user_data"][username][key] = new_data
        save_cache(cache)
    def write():
        try:
            conn = get_db(); cur = conn.cursor()
            # Sécurité : key est validé contre allowed list avant d'arriver ici
            col_map = {
                "fridge_items": "fridge_items",
                "shopping_list": "shopping_list",
                "recipes": "recipes",
                "settings": "settings"
            }
            safe_col = col_map[key]
            sql = (
                f"INSERT INTO user_data (username, {safe_col}) VALUES (%s, %s) "
                f"ON CONFLICT (username) DO UPDATE SET {safe_col} = %s"
            )
            cur.execute(sql, (username, json.dumps(new_data), json.dumps(new_data)))
            conn.commit(); cur.close(); conn.close()
        except Exception as e:
            print(f"Supabase userdata error: {e}")
    supabase_write(write)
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
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/community", methods=["POST"])
def post_community():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        recipe = request.json.get("recipe")
        if not recipe:
            return jsonify({"success": False, "error": "Recette manquante"}), 400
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
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/community/<recipe_id>/like", methods=["POST"])
def like_community(recipe_id):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT likes FROM community_recipes WHERE id = %s", (recipe_id,))
        row = dict_row(cur, cur.fetchone())
        if not row:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Recette introuvable"}), 404
        likes = json.loads(row["likes"] or "[]")
        if user["username"] in likes:
            likes.remove(user["username"])
        else:
            likes.append(user["username"])
        cur.execute("UPDATE community_recipes SET likes = %s WHERE id = %s", (json.dumps(likes), recipe_id))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True, "likes": likes})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/community/<recipe_id>/comment", methods=["POST"])
def comment_community(recipe_id):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    try:
        text = (request.json.get("text") or "").strip()
        if not text:
            return jsonify({"success": False, "error": "Commentaire vide"}), 400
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
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/community/<recipe_id>", methods=["DELETE"])
def delete_community(recipe_id):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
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
        return jsonify({"success": False, "error": str(e)}), 500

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

@app.route("/api/groq", methods=["POST"])
def groq_proxy():
    """Proxy sécurisé vers l'API Groq avec rotation automatique des 4 clés."""
    # Vérification de session optionnelle (décommentez si vous voulez restreindre aux utilisateurs connectés)
    # token = request.cookies.get("session_token") or request.headers.get("X-Session-Token", "")
    # with cache_lock:
    #     if token not in cache["sessions"]:
    #         return jsonify({"error": "Non authentifié"}), 401

    if not _GROQ_KEYS:
        return jsonify({"error": "Aucune clé Groq configurée sur le serveur"}), 503

    body = request.get_json(silent=True)
    if not body:
        return jsonify({"error": "Corps JSON manquant"}), 400

    # Sécurité : on n'autorise que les champs légitimes
    allowed_fields = {"model", "messages", "temperature", "max_tokens", "stream",
                      "top_p", "stop", "response_format"}
    filtered = {k: v for k, v in body.items() if k in allowed_fields}
    if "messages" not in filtered:
        return jsonify({"error": "Champ 'messages' requis"}), 400

    errors = []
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
                err_body = _json_mod.loads(e.read().decode("utf-8"))
                msg = err_body.get("error", {}).get("message", msg)
            except Exception:
                pass
            errors.append(f"clé {(_groq_key_index % len(_GROQ_KEYS)) + 1}: {msg}")
            if status in (401, 403, 429):
                _rotate_groq_key(f"HTTP {status}")
                continue
            # Erreur serveur Groq : on tente la clé suivante
            if status >= 500:
                _rotate_groq_key(f"server_{status}")
                continue
            # Autre erreur HTTP non récupérable
            return jsonify({"error": msg}), status
        except Exception as e:
            errors.append(f"clé {(_groq_key_index % len(_GROQ_KEYS)) + 1}: {str(e)}")
            _rotate_groq_key(str(e))

    return jsonify({"error": "Toutes les clés Groq ont échoué : " + " | ".join(errors)}), 503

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

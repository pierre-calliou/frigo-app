from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import os
import hashlib
import uuid
from datetime import datetime
import pg8000
import urllib.parse


def get_db():
    return pg8000.connect(
        host="aws-1-eu-west-1.pooler.supabase.com",
        port=6543,
        database="postgres",
        user="postgres.ahzzvqbtmpsffztrdczt",
        password="Frigo$2024#Kx9mP",
        ssl_context=True
    )
    return pg8000.connect(
        host=db_host,
        port=db_port,
        database=db_name,
        user=db_user,
        password=db_password,
        ssl_context=True
    )


app = Flask(__name__)
CORS(app)





    

    # Séparer le schéma
    scheme, rest = url.split("://", 1)

    # Séparer userinfo (@dernier) du host
    at_idx = rest.rfind("@")
    userinfo = rest[:at_idx]
    hostpart = rest[at_idx + 1:]

    # Séparer user et password (premier ":")
    colon_idx = userinfo.index(":")
    db_user = urllib.parse.unquote(userinfo[:colon_idx])
    db_password = urllib.parse.unquote(userinfo[colon_idx + 1:])

    # Séparer host:port/dbname
    slash_idx = hostpart.index("/")
    host_port = hostpart[:slash_idx]
    db_name = hostpart[slash_idx + 1:]

    if ":" in host_port:
        db_host, db_port_str = host_port.rsplit(":", 1)
        db_port = int(db_port_str)
    else:
        db_host = host_port
        db_port = 5432

    conn = pg8000.connect(
        host=db_host,
        port=db_port,
        database=db_name,
        user=db_user,
        password=db_password,
        ssl_context=True
    )
    conn.autocommit = False
    return conn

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
    cur.close()
    conn.close()

try:
    init_db()
    print("DB initialized")
except Exception as e:
    print(f"DB init error: {e}")

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def get_user_by_token(token):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT username FROM sessions WHERE token = %s", (token,))
        session = dict_row(cur, cur.fetchone())
        if not session:
            cur.close(); conn.close()
            return None
        cur.execute("SELECT * FROM users WHERE username = %s", (session['username'],))
        user = dict_row(cur, cur.fetchone())
        cur.close(); conn.close()
        return user
    except:
        return None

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
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE username = %s", (username,))
        if dict_row(cur, cur.fetchone()):
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Cet identifiant est déjà utilisé"}), 409
        user_id = str(uuid.uuid4())
        cur.execute("INSERT INTO users (id, username, name, password_hash, created_at) VALUES (%s, %s, %s, %s, %s)",
            (user_id, username, name or username, hash_password(password), datetime.now().isoformat()))
        cur.execute("INSERT INTO user_data (username) VALUES (%s) ON CONFLICT (username) DO NOTHING", (username,))
        token = str(uuid.uuid4())
        cur.execute("INSERT INTO sessions (token, username, created_at) VALUES (%s, %s, %s)",
            (token, username, datetime.now().isoformat()))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True, "token": token, "user": {"email": username, "name": name or username}})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.json
    username = (data.get("username") or data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username = %s", (username,))
        user = dict_row(cur, cur.fetchone())
        if not user or user['password_hash'] != hash_password(password):
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401
        token = str(uuid.uuid4())
        cur.execute("INSERT INTO sessions (token, username, created_at) VALUES (%s, %s, %s)",
            (token, username, datetime.now().isoformat()))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True, "token": token, "user": {"email": username, "name": user['name']}})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/auth/logout", methods=["POST"])
def logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("DELETE FROM sessions WHERE token = %s", (token,))
        conn.commit(); cur.close(); conn.close()
    except: pass
    return jsonify({"success": True})

@app.route("/api/auth/me", methods=["GET"])
def me():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    return jsonify({"success": True, "user": {"email": user['username'], "name": user['name']}})

@app.route("/api/userdata/<key>", methods=["GET"])
def get_userdata(key):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    allowed = ['fridge_items', 'shopping_list', 'recipes', 'settings']
    if key not in allowed:
        return jsonify({"success": False, "error": "Clé non autorisée"}), 400
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute(f"SELECT {key} FROM user_data WHERE username = %s", (user['username'],))
        row = dict_row(cur, cur.fetchone())
        cur.close(); conn.close()
        value = json.loads(row[key]) if row and row[key] else ([] if key != 'settings' else {})
        return jsonify({"success": True, "data": value})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/userdata/<key>", methods=["POST"])
def set_userdata(key):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    allowed = ['fridge_items', 'shopping_list', 'recipes', 'settings']
    if key not in allowed:
        return jsonify({"success": False, "error": "Clé non autorisée"}), 400
    try:
        data = request.json.get("data")
        conn = get_db(); cur = conn.cursor()
        cur.execute(
            f"INSERT INTO user_data (username, {key}) VALUES (%s, %s) ON CONFLICT (username) DO UPDATE SET {key} = %s",
            (user['username'], json.dumps(data), json.dumps(data)))
        conn.commit(); cur.close(); conn.close()
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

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

@app.route("/api/health", methods=["GET"])
def health():
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT COUNT(*) as count FROM users")
        result = dict_row(cur, cur.fetchone())
        cur.close(); conn.close()
        return jsonify({"status": "ok", "users": result['count'], "db": "supabase", "timestamp": datetime.now().isoformat()})
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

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
                "id": r["id"],
                "author": r["author"],
                "author_name": r["author_name"],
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
        recipe_id = str(uuid.uuid4())
        now = datetime.now().isoformat()
        conn = get_db(); cur = conn.cursor()
        cur.execute(
            "INSERT INTO community_recipes (id, author, author_name, recipe, likes, comments, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (recipe_id, user["username"], user["name"], json.dumps(recipe), "[]", "[]", now)
        )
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
        conn = get_db(); cur = conn.cursor()
        cur.execute("SELECT comments FROM community_recipes WHERE id = %s", (recipe_id,))
        row = dict_row(cur, cur.fetchone())
        if not row:
            cur.close(); conn.close()
            return jsonify({"success": False, "error": "Recette introuvable"}), 404
        comments = json.loads(row["comments"] or "[]")
        comment = {
            "id": str(uuid.uuid4()),
            "author": user["username"],
            "author_name": user["name"],
            "text": text,
            "created_at": datetime.now().isoformat()
        }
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

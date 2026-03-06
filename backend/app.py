from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import os
import hashlib
import uuid
from datetime import datetime

app = Flask(__name__)
CORS(app)

# ============================
# STOCKAGE EN MÉMOIRE
# ============================
users = {}
sessions = {}
user_data = {}

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def get_user_by_token(token):
    email = sessions.get(token)
    if not email:
        return None
    return users.get(email)

def get_product_info(barcode):
    import urllib.request
    url = f"https://world.openfoodfacts.org/api/v0/product/{barcode}.json"
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            data = json.loads(response.read().decode())
            if data.get("status") == 1:
                product = data["product"]
                return {
                    "barcode": barcode,
                    "name": product.get("product_name") or product.get("product_name_fr") or "Produit inconnu",
                    "brand": product.get("brands", ""),
                    "image": product.get("image_url", ""),
                    "categories": product.get("categories", ""),
                    "quantity": product.get("quantity", ""),
                    "nutriscore": product.get("nutriscore_grade", "").upper(),
                }
    except Exception as e:
        print(f"Erreur API: {e}")
    return None

# ============================
# AUTH
# ============================
@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.json
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    name = (data.get("name") or "").strip()
    if not email or not password:
        return jsonify({"success": False, "error": "Email et mot de passe requis"}), 400
    if len(password) < 6:
        return jsonify({"success": False, "error": "Mot de passe trop court (6 caractères minimum)"}), 400
    if email in users:
        return jsonify({"success": False, "error": "Cet email est déjà utilisé"}), 409
    users[email] = {
        "id": str(uuid.uuid4()),
        "email": email,
        "name": name or email.split("@")[0],
        "password_hash": hash_password(password),
        "created_at": datetime.now().isoformat()
    }
    user_data[email] = {"fridge": [], "pantry": []}
    token = str(uuid.uuid4())
    sessions[token] = email
    return jsonify({"success": True, "token": token, "user": {"email": email, "name": users[email]["name"]}})

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.json
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not email or not password:
        return jsonify({"success": False, "error": "Email et mot de passe requis"}), 400
    user = users.get(email)
    if not user or user["password_hash"] != hash_password(password):
        return jsonify({"success": False, "error": "Email ou mot de passe incorrect"}), 401
    token = str(uuid.uuid4())
    sessions[token] = email
    return jsonify({"success": True, "token": token, "user": {"email": email, "name": user["name"]}})

@app.route("/api/auth/logout", methods=["POST"])
def logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    sessions.pop(token, None)
    return jsonify({"success": True})

@app.route("/api/auth/me", methods=["GET"])
def me():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    user = get_user_by_token(token)
    if not user:
        return jsonify({"success": False, "error": "Non connecté"}), 401
    return jsonify({"success": True, "user": {"email": user["email"], "name": user["name"]}})

# ============================
# SCAN BARCODE DEPUIS IMAGE
# ============================
@app.route("/api/scan/image", methods=["POST"])
def scan_image():
    """Décode un code-barres depuis une image envoyée par le frontend"""
    try:
        from PIL import Image
        from pyzbar.pyzbar import decode
        import io
        import base64

        data = request.json
        image_data = data.get("image", "")

        # Retirer le préfixe base64 si présent
        if "," in image_data:
            image_data = image_data.split(",")[1]

        img_bytes = base64.b64decode(image_data)
        img = Image.open(io.BytesIO(img_bytes))

        # Convertir en RGB si nécessaire
        if img.mode != "RGB":
            img = img.convert("RGB")

        barcodes = decode(img)

        if not barcodes:
            # Essayer en améliorant le contraste
            from PIL import ImageEnhance, ImageFilter
            img_enhanced = ImageEnhance.Contrast(img).enhance(2.0)
            img_enhanced = img_enhanced.filter(ImageFilter.SHARPEN)
            barcodes = decode(img_enhanced)

        if barcodes:
            barcode_value = barcodes[0].data.decode("utf-8")
            product = get_product_info(barcode_value)
            if product:
                return jsonify({"success": True, "barcode": barcode_value, "product": product})
            return jsonify({"success": True, "barcode": barcode_value, "product": None})

        return jsonify({"success": False, "error": "Aucun code-barres détecté"}), 404

    except ImportError:
        return jsonify({"success": False, "error": "pyzbar non installé"}), 500
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

# ============================
# SCAN PAR CODE-BARRES
# ============================
@app.route("/api/scan/<barcode>", methods=["GET"])
def scan_product(barcode):
    product = get_product_info(barcode)
    if product:
        return jsonify({"success": True, "product": product})
    return jsonify({"success": False, "error": "Produit non trouvé"}), 404

# ============================
# HEALTH
# ============================
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "users": len(users), "timestamp": datetime.now().isoformat()})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

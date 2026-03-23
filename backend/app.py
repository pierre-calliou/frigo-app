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
    # Accepter soit "username" soit "email"
    username = (data.get("username") or data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    name = (data.get("name") or "").strip()
    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400
    if len(password) < 4:
        return jsonify({"success": False, "error": "Mot de passe trop court (4 caractères minimum)"}), 400
    if username in users:
        return jsonify({"success": False, "error": "Cet identifiant est déjà utilisé"}), 409
    users[username] = {
        "id": str(uuid.uuid4()),
        "email": username,
        "name": name or username,
        "password_hash": hash_password(password),
        "created_at": datetime.now().isoformat()
    }
    user_data[username] = {"fridge": [], "pantry": []}
    token = str(uuid.uuid4())
    sessions[token] = username
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": users[username]["name"]}})

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.json
    username = (data.get("username") or data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"success": False, "error": "Identifiant et mot de passe requis"}), 400
    user = users.get(username)
    if not user or user["password_hash"] != hash_password(password):
        return jsonify({"success": False, "error": "Identifiant ou mot de passe incorrect"}), 401
    token = str(uuid.uuid4())
    sessions[token] = username
    return jsonify({"success": True, "token": token, "user": {"email": username, "name": user["name"]}})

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
    """Décode un code-barres depuis une image avec OpenCV"""
    try:
        import cv2
        import numpy as np
        import io
        import base64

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

        # Essai 1 : image originale
        ok, decoded, _, _ = detector.detectAndDecodeWithType(img)
        if ok and decoded and decoded[0]:
            barcode_value = decoded[0]
            product = get_product_info(barcode_value)
            return jsonify({"success": True, "barcode": barcode_value, "product": product})

        # Essai 2 : image en niveaux de gris + contraste
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        gray = cv2.equalizeHist(gray)
        img2 = cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
        ok2, decoded2, _, _ = detector.detectAndDecodeWithType(img2)
        if ok2 and decoded2 and decoded2[0]:
            barcode_value = decoded2[0]
            product = get_product_info(barcode_value)
            return jsonify({"success": True, "barcode": barcode_value, "product": product})

        # Essai 3 : redimensionner si image trop grande
        h, w = img.shape[:2]
        if w > 1200:
            scale = 1200 / w
            img3 = cv2.resize(img, (int(w*scale), int(h*scale)))
            ok3, decoded3, _, _ = detector.detectAndDecodeWithType(img3)
            if ok3 and decoded3 and decoded3[0]:
                barcode_value = decoded3[0]
                product = get_product_info(barcode_value)
                return jsonify({"success": True, "barcode": barcode_value, "product": product})

        return jsonify({"success": False, "error": "Aucun code-barres détecté"}), 404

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

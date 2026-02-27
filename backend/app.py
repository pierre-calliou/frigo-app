from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import os
from datetime import datetime

app = Flask(__name__)
CORS(app)

# Stockage en mémoire (à remplacer par une base de données plus tard)
fridge_items = []

# Données produits simulées (à connecter à Open Food Facts API)
def get_product_info(barcode):
    """Récupère les infos produit via Open Food Facts API"""
    import urllib.request
    url = f"https://world.openfoodfacts.org/api/v0/product/{barcode}.json"
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            data = json.loads(response.read().decode())
            if data.get("status") == 1:
                product = data["product"]
                return {
                    "barcode": barcode,
                    "name": product.get("product_name", "Produit inconnu"),
                    "brand": product.get("brands", ""),
                    "image": product.get("image_url", ""),
                    "categories": product.get("categories", ""),
                    "quantity": product.get("quantity", ""),
                    "nutriscore": product.get("nutriscore_grade", "").upper(),
                }
    except Exception as e:
        print(f"Erreur API: {e}")
    return None

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "timestamp": datetime.now().isoformat()})

@app.route("/api/scan/<barcode>", methods=["GET"])
def scan_product(barcode):
    """Scan un produit par code-barres"""
    product = get_product_info(barcode)
    if product:
        return jsonify({"success": True, "product": product})
    return jsonify({"success": False, "error": "Produit non trouvé"}), 404

@app.route("/api/fridge", methods=["GET"])
def get_fridge():
    """Retourne tous les produits du frigo"""
    return jsonify({"items": fridge_items})

@app.route("/api/fridge", methods=["POST"])
def add_to_fridge():
    """Ajoute un produit dans le frigo"""
    data = request.json
    barcode = data.get("barcode")
    
    if not barcode:
        return jsonify({"success": False, "error": "Code-barres manquant"}), 400
    
    # Vérifier si déjà dans le frigo
    for item in fridge_items:
        if item["barcode"] == barcode:
            item["quantity"] = item.get("quantity_in_fridge", 1) + 1
            item["quantity_in_fridge"] = item.get("quantity_in_fridge", 1) + 1
            return jsonify({"success": True, "item": item, "message": "Quantité mise à jour"})
    
    product = get_product_info(barcode)
    if not product:
        # Produit manuel si non trouvé
        product = {
            "barcode": barcode,
            "name": data.get("name", "Produit inconnu"),
            "brand": "",
            "image": "",
            "categories": "",
            "quantity": "",
            "nutriscore": "",
        }
    
    product["quantity_in_fridge"] = 1
    product["added_at"] = datetime.now().isoformat()
    fridge_items.append(product)
    
    return jsonify({"success": True, "item": product, "message": "Produit ajouté"})

@app.route("/api/fridge/<barcode>", methods=["DELETE"])
def remove_from_fridge(barcode):
    """Supprime un produit du frigo"""
    global fridge_items
    fridge_items = [item for item in fridge_items if item["barcode"] != barcode]
    return jsonify({"success": True, "message": "Produit supprimé"})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

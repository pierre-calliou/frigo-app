# 🧊 FrigoSmart
  
Application de gestion de frigo intelligente — scan de produits, suivi des stocks et bientôt des recettes.

## Structure du projet

```
frigo-app/
├── backend/          → Flask API (Python) — déployé sur Railway
│   ├── app.py
│   ├── requirements.txt
│   ├── Procfile
│   └── railway.json
└── frontend/         → Site statique HTML — déployé sur Vercel
    ├── index.html
    └── vercel.json
```

---

## 🚀 Déploiement

### 1. GitHub — Préparer le repo

```bash
git init
git add .
git commit -m "initial commit"
git remote add origin https://github.com/TON-USERNAME/frigo-app.git
git push -u origin main
```

---

### 2. render — Backend Flask

1. Va sur [railway.app](https://railway.app) et connecte-toi avec GitHub
2. Clique **New Project → Deploy from GitHub repo**
3. Sélectionne ton repo, et choisis le dossier **`backend/`** comme root directory
   - Dans les settings du service : **Root Directory** = `backend`
4. Railway va détecter automatiquement le `Procfile` et lancer `gunicorn app:app`
5. Une fois déployé, copie l'URL publique (ex: `https://frigo-app-production.up.railway.app`)

---

### 3. Frontend — Mettre à jour l'URL du backend

Ouvre `frontend/index.html` et remplace la ligne :
```javascript
: 'https://YOUR-RAILWAY-APP.up.railway.app'
```
par l'URL de ton Railway, par exemple :
```javascript
: 'https://frigo-app-production.up.railway.app'
```

Puis commit et push :
```bash
git add frontend/index.html
git commit -m "update railway URL"
git push
```

---

### 4. Vercel — Frontend

1. Va sur [vercel.com](https://vercel.com) et connecte-toi avec GitHub
2. Clique **Add New → Project**
3. Sélectionne ton repo GitHub
4. Configure :
   - **Root Directory** : `frontend`
   - **Framework Preset** : Other (site statique)
5. Clique **Deploy** 🎉

Ton site sera disponible sur `https://frigo-app.vercel.app` (ou similaire).

---

## 🔧 Développement local

### Backend
```bash
cd backend
pip install -r requirements.txt
python app.py
# → http://localhost:5000
```

### Frontend
Ouvre simplement `frontend/index.html` dans ton navigateur.
L'app détecte automatiquement `localhost` et utilise `http://localhost:5000`.

---

## 📡 API Endpoints

| Méthode | Route | Description |
|---------|-------|-------------|
| GET | `/api/health` | Statut du serveur |
| GET | `/api/scan/:barcode` | Lookup produit via Open Food Facts |
| GET | `/api/fridge` | Liste des produits dans le frigo |
| POST | `/api/fridge` | Ajouter un produit |
| DELETE | `/api/fridge/:barcode` | Supprimer un produit |

---

## 📝 Pages

| # | Page | Statut |
|---|------|--------|
| 1 | 🏠 Accueil | ✅ Terminé |
| 2 | 📷 Scanner | ✅ Terminé |
| 3 | 🍳 Recettes | ✅ Terminé |
| 4 | 📊 Statistiques | ✅ Terminé |
| 5 | ⚙️ Réglages | ✅ Terminé |

soutenez le groupe de terminal de NSI du lycée !!!!!


Merci arthur !

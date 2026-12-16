# ReviveFood 🥦

**ReviveFood** est un frigo intelligent qui aide à réduire le gaspillage alimentaire. L'application permet de suivre les aliments de son réfrigérateur, de surveiller leurs dates de péremption et de trouver des idées de recettes pour mieux les utiliser.

🌐 **Site web : [https://revivefood.vercel.app](https://revivefood.vercel.app)**

Projet réalisé par **5 élèves** dans le cadre d'une mini-entreprise au lycée.

---

## ✨ Fonctionnalités

- **Gestion du réfrigérateur** : ajouter, consulter et supprimer les produits.
- **Scan de produits** : retrouver les informations d'un produit à partir de son code-barres, avec Open Food Facts.
- **Suivi des dates** : repérer les aliments à consommer prochainement.
- **Recettes anti-gaspillage** : obtenir des idées de recettes à partir des aliments disponibles.
- **Liste de courses** : préparer les prochains achats.
- **Compte utilisateur** : retrouver ses données et ses préférences.
- **Communauté** : partager et découvrir des recettes.
- **Statistiques** : visualiser des informations liées à son utilisation et à son frigo.

L'interface est conçue comme une application web installable (PWA), utilisable depuis un navigateur compatible.

## 🧱 Technologies

| Partie | Technologies |
| --- | --- |
| Frontend | HTML, CSS, JavaScript |
| Hébergement du frontend | Vercel |
| Backend | Python, Flask |
| Serveur de production | Gunicorn |
| Hébergement du backend | Render |
| Base de données | PostgreSQL (Supabase) |
| Recherche de produits | Open Food Facts |
| Génération assistée de recettes | Services d'IA configurés côté serveur |

Les clés API et les identifiants de connexion sont configurés dans les variables d'environnement du backend. Ils ne doivent pas être ajoutés au dépôt Git.

## 📁 Structure du dépôt

```text
frigo-app/
├── backend/
│   ├── app.py                 # API Flask
│   ├── requirements.txt       # Dépendances Python
│   ├── Procfile               # Commande de démarrage Gunicorn
│   ├── nixpacks.toml
│   └── supabase_setup.sql     # Création et sécurisation des tables
├── frontend/
│   ├── index.html             # Application principale
│   ├── login.html             # Connexion
│   ├── privacy.html           # Confidentialité et cookies
│   ├── style.css              # Styles
│   ├── manifest.json          # Configuration PWA
│   ├── sw.js                  # Service worker
│   ├── vercel.json            # Configuration Vercel et en-têtes HTTP
│   ├── robots.txt
│   ├── sitemap.xml
│   └── ...                    # Scripts et ressources de l'interface
└── render.yaml                # Configuration du service backend Render
```

## 🚀 Déploiement

Le dépôt est organisé pour déployer séparément le frontend et le backend.

### Frontend — Vercel

Le frontend se trouve dans le dossier `frontend/`.

1. Connecter le dépôt GitHub à Vercel.
2. Choisir le dossier racine (`Root Directory`) `frontend`.
3. Utiliser le preset **Other** pour le site statique si Vercel le demande.
4. Déployer le projet et associer le domaine voulu.

Le site public est : **https://revivefood.vercel.app**.

### Backend — Render

Le backend se trouve dans le dossier `backend/`. Le fichier `render.yaml`, à la racine du dépôt, décrit le service Render.

- **Runtime** : Python
- **Répertoire racine** : `backend`
- **Installation** : `pip install -r requirements.txt`
- **Démarrage** : `gunicorn app:app --workers 1 --threads 8 --timeout 180`
- **Vérification de santé** : `/api/health`

Les variables d'environnement (base de données, clés des services externes et configuration des e-mails) doivent être renseignées dans le tableau de bord Render. Ne publiez jamais leurs valeurs dans le dépôt.

### Base de données — Supabase

Le fichier `backend/supabase_setup.sql` contient le script de préparation de la base PostgreSQL. Il est destiné à être exécuté dans l'éditeur SQL du projet Supabase.

Le backend utilise les paramètres de connexion fournis par variables d'environnement. Ne partagez pas les mots de passe ni les chaînes de connexion.

## 💻 Développement local

### 1. Récupérer le projet

```bash
git clone https://github.com/pierre-calliou/frigo-app.git
cd frigo-app
```

### 2. Lancer le backend

```bash
cd backend
python -m venv .venv
```

Activer l'environnement virtuel :

```bash
# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate
```

Installer les dépendances et lancer l'application :

```bash
pip install -r requirements.txt
python app.py
```

Le backend nécessite une configuration locale de ses variables d'environnement et de sa base de données.

### 3. Ouvrir le frontend

Ouvrir `frontend/index.html` dans un navigateur ou utiliser un serveur web local. Pour que toutes les fonctionnalités qui communiquent avec l'API marchent, vérifier que l'adresse du backend utilisée par le frontend correspond à l'instance locale ou distante souhaitée.

## 🔐 Sécurité et confidentialité

- Les secrets et clés API doivent rester dans les variables d'environnement du serveur.
- Le dépôt contient une configuration d'en-têtes de sécurité pour le frontend dans `frontend/vercel.json`.
- Le script SQL active la sécurité au niveau des lignes (RLS) sur les tables et retire les droits des rôles API publics.
- Consultez la page [Confidentialité et cookies](https://revivefood.vercel.app/privacy.html) pour les informations destinées aux utilisateurs.

## 🌱 Notre objectif

ReviveFood veut rendre la lutte contre le gaspillage alimentaire plus simple au quotidien : mieux connaître ce que l'on a déjà, consommer les produits à temps et cuisiner avec ce qui se trouve dans son frigo.

---

*ReviveFood — Moins de gaspillage, plus d'idées !*

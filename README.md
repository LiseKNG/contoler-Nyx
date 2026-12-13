# Nyx Controle

Application web FR de contrôle d'accessibilité WhatsApp avec comptes utilisateurs et préparation de signalements assistés.

## Limite importante
WhatsApp ne fournit pas d'API publique permettant de confirmer qu'un numéro est banni. Le module de contrôle valide le format du numéro et ouvre une conversation `wa.me` pour une vérification manuelle. Le résultat est volontairement présenté comme **« À vérifier dans WhatsApp »**, jamais comme une preuve de bannissement.

Le module de signalement prépare un dossier et redirige l'utilisateur vers les outils officiels WhatsApp. Il n'envoie pas de signalements automatisés et ne permet pas de lancer des signalements en masse.

## Structure
- `frontend/` : React + TypeScript + Vite
- `backend/app/main.py` : FastAPI + SQLAlchemy
- `api/index.py`, `vercel.json`, `requirements.txt`, `.python-version` : déploiement Vercel (frontend et API sur le même domaine)

## Déploiement Vercel
1. **GitHub** (depuis ce dossier) :
```bash
git init && git add . && git commit -m "NYX CONTROLE pour Vercel"
git branch -M main && git remote add origin https://github.com/VOTRE_COMPTE/nyx-controle.git
git push -u origin main
```
2. **PostgreSQL** : créez une base (Neon ou Supabase, par exemple depuis Vercel → Storage / Marketplace). Copiez l'URL **poolée**, avec `?sslmode=require`.
3. **Vercel** → Add New Project → importez le dépôt. Laissez **Root Directory** à la racine ; `vercel.json` définit le build.
4. **Environment Variables** :

| Variable | Valeur |
|---|---|
| `DATABASE_URL` | `postgresql://user:motdepasse@hote/base?sslmode=require` |
| `JWT_SECRET` | résultat de `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `ACCESS_TOKEN_MINUTES` | facultatif (720) |

Ne définissez pas `VITE_API_URL` : le frontend appelle `/api` sur le même domaine. `FRONTEND_ORIGIN` et `VITE_API_URL` ne servent que si le frontend est hébergé ailleurs.
Utilisez une base différente pour les déploiements Preview.

5. **Deploy**. Après un changement de variable, relancez un déploiement.
6. **Vérifier** : ouvrez `https://VOTRE-APP.vercel.app/api/health`, puis lancez
```bash
python scripts/smoke_test.py https://VOTRE-APP.vercel.app
```
Ce test crée un compte et des données factices dans la base.

## Lancer en local
```bash
docker compose up -d                 # PostgreSQL
cd backend
python -m venv .venv                 # activer : .venv\Scripts\activate ou source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                 # Windows : copy ; puis définir JWT_SECRET
uvicorn app.main:app --reload
```
Dans un second terminal : `cd frontend && npm ci && npm run dev` → http://localhost:5173. Documentation API : http://localhost:8000/api/docs

## Routes
`GET /api/health` · `POST /api/auth/register` · `POST /api/auth/login` · `GET /api/me` · `GET|POST /api/checks` · `GET|POST /api/reports`

## Sécurité
- Mots de passe hachés avec bcrypt ; JWT signé, expirant, avec secret obligatoire.
- Limites sur 15 minutes : 8 échecs de connexion par email et IP, 10 inscriptions par IP.
- Le jeton reste en `localStorage` : la déconnexion ne le révoque pas côté serveur avant expiration.

## Base de données
Les tables manquantes sont créées automatiquement. Une future modification de colonnes demandera un outil de migration (Alembic). Les données d'un ancien fichier SQLite ne sont pas transférées.

## Fonctions incluses
- Inscription et connexion par email/mot de passe
- JWT, mots de passe hachés
- Dashboard
- Vérification du format international (E.164) et ouverture WhatsApp
- Historique des contrôles
- Préparation d'un signalement assisté avec confirmation
- Historique des dossiers de signalement
- Interface responsive bleu glacier / glassmorphism

## Encore à prévoir
Vérification d'email, récupération de mot de passe, sauvegardes, supervision et audit de sécurité.

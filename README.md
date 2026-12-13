# ik-auth-app

Petite application Node.js 24 dont toutes les pages exigent une connexion avec un compte Infomaniak (OAuth2 avec PKCE).
Une fois connecté, l'utilisateur voit les informations de son profil Infomaniak. Aucun jeton n'est affiché ni stocké.

## 1. Créer l'application dans Infomaniak
1. Ouvrez le Manager, puis **Profil > Applications** (https://manager.infomaniak.com/v3/ng/profile/user/applications/list).
2. Cliquez sur **Créer une nouvelle application** et choisissez le type **Web Front-End**.
3. Comme URL de redirection, indiquez `https://VOTRE-DOMAINE/auth/callback`.
4. Notez le **Client ID** et le **Client Secret**.

## 2. Créer le site Node.js
1. Ouvrez le Manager, puis **Hébergement Web > Ajouter > Projet avec technologies avancées > Node.js**, et choisissez la **version 24**.
2. Choisissez la **méthode personnalisée** et importez ce dossier (ZIP, SFTP ou SSH), sans `node_modules`.
3. Dans les **paramètres avancés** du site :
   - Commande de construction : `npm install --omit=dev`
   - Commande de lancement : `npm start`
   - Port : le même que `PORT` dans `.env`
4. Activez le certificat SSL du domaine.

## 3. Configuration
Copiez `.env.example` en `.env` à la racine du projet, puis remplissez les valeurs.
Ne mettez jamais ce fichier dans un dépôt Git.

## Routes
| Route | Rôle |
|---|---|
| `/` | Page protégée qui affiche le profil |
| `/login` | Redirige vers la page de connexion Infomaniak |
| `/auth/callback` | Point de retour OAuth |
| `/logout` | Déconnexion |
| `/health` | Contrôle de santé (sans authentification) |

## Remarques
- Sans `ALLOWED_EMAILS`, **n'importe quel** titulaire d'un compte Infomaniak peut se connecter. Renseignez cette variable pour limiter l'accès.
- Si l'échange du jeton renvoie une erreur 401, essayez `IK_TOKEN_AUTH=basic`.
- Les sessions sont gardées en mémoire, donc un redémarrage déconnecte tout le monde. Ce n'est pas un problème pour une seule instance.
- Test local : `npm install`, puis `npm start` avec `IK_REDIRECT_URI=http://localhost:3000/auth/callback`. Cette URL doit aussi être déclarée dans l'application Infomaniak.

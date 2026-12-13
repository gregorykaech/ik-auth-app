// Application protégée par la connexion Infomaniak (OAuth2 Authorization Code + PKCE)
// Node.js 24 — dépendances : express, express-session

import crypto from 'node:crypto';
import express from 'express';
import session from 'express-session';

// Charge un fichier .env s'il existe (fonction native de Node.js)
try { process.loadEnvFile(); } catch { /* pas de .env : on utilise les variables d'environnement */ }

// ---------- Configuration ----------
const cfg = {
  port: Number(process.env.PORT) || 3000,
  clientId: required('IK_CLIENT_ID'),
  clientSecret: required('IK_CLIENT_SECRET'),
  redirectUri: required('IK_REDIRECT_URI'),          // ex. https://monapp.ch/auth/callback
  sessionSecret: required('SESSION_SECRET'),
  scope: process.env.IK_SCOPE || 'openid profile email',
  tokenAuth: (process.env.IK_TOKEN_AUTH || 'post').toLowerCase(), // 'post' ou 'basic'
  allowed: (process.env.ALLOWED_EMAILS || '')
    .split(',').map(s => s.trim().toLowerCase()).filter(Boolean),
  authorizeUrl: process.env.IK_AUTHORIZE_URL || 'https://login.infomaniak.com/authorize',
  tokenUrl: process.env.IK_TOKEN_URL || 'https://login.infomaniak.com/token',
  userinfoUrl: process.env.IK_USERINFO_URL || 'https://login.infomaniak.com/oauth2/userinfo',
};

function required(name) {
  const v = process.env[name];
  if (!v) { console.error(`Variable d'environnement manquante : ${name}`); process.exit(1); }
  return v;
}

// ---------- Utilitaires ----------
const b64url = buf => buf.toString('base64url');
const randomToken = () => b64url(crypto.randomBytes(32));
const pkceChallenge = verifier => b64url(crypto.createHash('sha256').update(verifier).digest());

const esc = v => String(v)
  .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;');

// Renvoie l'URL si c'est une adresse https valide, sinon null (utilisé pour la photo de profil)
function httpsUrl(v) {
  try { const u = new URL(String(v)); return u.protocol === 'https:' ? u.href : null; }
  catch { return null; }
}

// Champs jamais affichés, par précaution
const SECRET_KEY = /(token|secret|password|passwd|code|nonce|session)/i;

function page(title, body) {
  return `<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>
<style>
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:760px;margin:48px auto;padding:0 20px;color:#1d2433;background:#f6f7fb}
  .card{position:relative;background:#fff;border-radius:14px;padding:28px 32px;box-shadow:0 2px 12px rgba(0,0,0,.06)}
  h1{font-size:1.4rem;margin:0 0 18px}
  img.avatar{position:absolute;top:20px;right:24px;width:64px;height:64px;border-radius:50%;object-fit:cover;box-shadow:0 1px 6px rgba(0,0,0,.12)}
  .has-avatar h1{padding-right:84px;min-height:64px;display:flex;align-items:center}
  table{width:100%;border-collapse:collapse;font-size:.95rem}
  th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #eceef3;vertical-align:top;word-break:break-word}
  th{width:34%;color:#5b6478;font-weight:600}
  a.btn{display:inline-block;margin-top:22px;padding:10px 18px;border-radius:8px;background:#0098ff;color:#fff;text-decoration:none;font-weight:600}
  a.btn.alt{background:#e7ebf3;color:#1d2433}
  p.muted{color:#5b6478}
</style></head>
<body><div class="card">${body}</div></body></html>`;
}

// ---------- Application ----------
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // HTTPS terminé par le proxy Infomaniak

app.use(session({
  name: 'ik.sid',
  secret: cfg.sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: 'auto', sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000 },
}));

app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src https:; form-action 'self'; frame-ancestors 'none'",
    'Cache-Control': 'no-store',
  });
  next();
});

const requireAuth = (req, res, next) => (req.session.user ? next() : res.redirect('/login'));

// Page protégée : affiche les identifiants de connexion (sans aucun jeton)
app.get('/', requireAuth, (req, res) => {
  const user = req.session.user;
  const picture = httpsUrl(user.picture);
  const rows = Object.entries(user)
    .filter(([k]) => !SECRET_KEY.test(k) && !(k === 'picture' && picture))
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</td></tr>`)
    .join('');
  const avatar = picture ? `<img class="avatar" src="${esc(picture)}" alt="Photo de profil">` : '';
  res.send(page('Mon compte', `
    <div class="${picture ? 'has-avatar' : ''}">
    ${avatar}
    <h1>Connecté avec Infomaniak</h1>
    <table>${rows}</table>
    <a class="btn alt" href="/logout">Se déconnecter</a>
    </div>`));
});

// Démarre la connexion
app.get('/login', (req, res) => {
  const state = randomToken();
  const verifier = randomToken();
  req.session.oauth = { state, verifier };

  const url = new URL(cfg.authorizeUrl);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    scope: cfg.scope,
    state,
    code_challenge: pkceChallenge(verifier),
    code_challenge_method: 'S256',
  });
  req.session.save(() => res.redirect(url.toString()));
});

// Retour d'Infomaniak
app.get('/auth/callback', async (req, res, next) => {
  try {
    const { code, state, error, error_description } = req.query;
    const pending = req.session.oauth;
    delete req.session.oauth;

    if (error) return res.status(401).send(page('Erreur', `<h1>Connexion refusée</h1><p class="muted">${esc(error_description || error)}</p><a class="btn" href="/login">Réessayer</a>`));
    if (!pending || !code || typeof state !== 'string' || state !== pending.state) {
      return res.status(400).send(page('Erreur', `<h1>Requête invalide</h1><p class="muted">Paramètre state incorrect ou session expirée.</p><a class="btn" href="/login">Réessayer</a>`));
    }

    // Échange du code contre un jeton (le jeton reste côté serveur, il n'est jamais affiché ni stocké)
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: String(code),
      redirect_uri: cfg.redirectUri,
      code_verifier: pending.verifier,
    });
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' };
    if (cfg.tokenAuth === 'basic') {
      headers.Authorization = 'Basic ' + Buffer.from(
        `${encodeURIComponent(cfg.clientId)}:${encodeURIComponent(cfg.clientSecret)}`).toString('base64');
    } else {
      body.set('client_id', cfg.clientId);
      body.set('client_secret', cfg.clientSecret);
    }

    const tokenRes = await fetch(cfg.tokenUrl, { method: 'POST', headers, body });
    if (!tokenRes.ok) throw new Error(`Token endpoint: HTTP ${tokenRes.status} ${await tokenRes.text()}`);
    const { access_token } = await tokenRes.json();
    if (!access_token) throw new Error('Pas de access_token dans la réponse');

    // Récupère le profil de l'utilisateur
    const infoRes = await fetch(cfg.userinfoUrl, {
      headers: { Authorization: `Bearer ${access_token}`, Accept: 'application/json' },
    });
    if (!infoRes.ok) throw new Error(`Userinfo: HTTP ${infoRes.status} ${await infoRes.text()}`);
    const info = await infoRes.json();

    // Liste blanche optionnelle
    const email = String(info.email || '').toLowerCase();
    if (cfg.allowed.length && !cfg.allowed.includes(email)) {
      return res.status(403).send(page('Accès refusé', `<h1>Accès refusé</h1><p class="muted">Le compte ${esc(email || '(sans e-mail)')} n'est pas autorisé.</p><a class="btn alt" href="/logout">Changer de compte</a>`));
    }

    // Nouvelle session (évite la fixation de session), on ne garde que le profil
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.user = info;
      req.session.save(() => res.redirect('/'));
    });
  } catch (err) {
    next(err);
  }
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('ik.sid');
    res.send(page('Déconnecté', `<h1>Vous êtes déconnecté</h1><a class="btn" href="/login">Se reconnecter</a>`));
  });
});

app.get('/health', (req, res) => res.type('text').send('ok'));

app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).send(page('Erreur', `<h1>Erreur de connexion</h1><p class="muted">Consultez les logs de l'application.</p><a class="btn" href="/login">Réessayer</a>`));
});

app.listen(cfg.port, () => console.log(`Application démarrée sur le port ${cfg.port}`));

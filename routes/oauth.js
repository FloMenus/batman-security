const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('../config/db');

const router = express.Router();

// LIMITE DE L'IA (étape 2) :
// Claude a d'abord suggéré d'utiliser crypto.randomBytes(32).toString('base64') pour générer
// le code_verifier PKCE. C'est incorrect : le base64 standard produit des caractères '+', '/'
// et '=' qui ne sont pas autorisés dans une URL sans encodage. La RFC 7636 exige un alphabet
// URL-safe (A-Z, a-z, 0-9, '-', '.', '_', '~'). La bonne méthode est toString('base64url')
// (disponible depuis Node.js 16) qui produit directement un base64 sans ces caractères.
// De plus, Claude a initialement confondu le scope GitHub 'email' (inexistant) avec le scope
// correct 'user:email'. L'IA a inventé un scope qui ne figure pas dans la doc officielle GitHub.

const PROVIDERS = {
    google: {
        authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
        tokenUrl: 'https://oauth2.googleapis.com/token',
        userInfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
        scopes: 'openid email profile',
        clientId: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    },
    github: {
        authUrl: 'https://github.com/login/oauth/authorize',
        tokenUrl: 'https://github.com/login/oauth/access_token',
        userInfoUrl: 'https://api.github.com/user',
        // GitHub n'est pas OIDC : il retourne un access token opaque, pas un JWT.
        // Il faut appeler /user séparément. Le scope 'email' n'existe pas chez GitHub,
        // le bon scope est 'user:email' (vérifié dans la doc officielle GitHub OAuth).
        scopes: 'read:user user:email',
        clientId: process.env.GITHUB_CLIENT_ID,
        clientSecret: process.env.GITHUB_CLIENT_SECRET,
    },
    discord: {
        authUrl: 'https://discord.com/oauth2/authorize',
        tokenUrl: 'https://discord.com/api/oauth2/token',
        userInfoUrl: 'https://discord.com/api/users/@me',
        scopes: 'identify email',
        clientId: process.env.DISCORD_CLIENT_ID,
        clientSecret: process.env.DISCORD_CLIENT_SECRET,
    },
};

// Stockage en mémoire des états PKCE en attente (state → { codeVerifier, provider })
// En production on utiliserait Redis ou la session, mais pour ce TP c'est suffisant.
const pendingStates = new Map();

function generateCodeVerifier() {
    return crypto.randomBytes(64).toString('base64url');
}

function generateCodeChallenge(verifier) {
    return crypto.createHash('sha256').update(verifier).digest('base64url');
}

// GET /auth/login/:provider — redirige vers le fournisseur OAuth
router.get('/login/:provider', (req, res) => {
    const provider = req.params.provider;
    const config = PROVIDERS[provider];
    if (!config) return res.status(404).send('Fournisseur inconnu.');

    const state = crypto.randomBytes(16).toString('hex');
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = generateCodeChallenge(codeVerifier);

    pendingStates.set(state, { codeVerifier, provider });
    // Nettoyage après 10 minutes pour éviter les fuites mémoire
    setTimeout(() => pendingStates.delete(state), 10 * 60 * 1000);

    const params = new URLSearchParams({
        client_id: config.clientId,
        redirect_uri: `${process.env.APP_URL}/auth/callback/${provider}`,
        response_type: 'code',
        scope: config.scopes,
        state,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
    });

    res.redirect(`${config.authUrl}?${params.toString()}`);
});

// GET /auth/callback/:provider — reçoit le code et échange contre un token
router.get('/callback/:provider', async (req, res) => {
    const provider = req.params.provider;
    const config = PROVIDERS[provider];
    if (!config) return res.status(404).send('Fournisseur inconnu.');

    const { code, state, error } = req.query;

    if (error) {
        return res.redirect(`/auth/login?error=${encodeURIComponent(error)}`);
    }

    const pending = pendingStates.get(state);
    if (!pending || pending.provider !== provider) {
        return res.status(400).send('State invalide ou expiré.');
    }
    pendingStates.delete(state);

    try {
        const accessToken = await exchangeCodeForToken(config, provider, code, pending.codeVerifier);
        const profile = await fetchUserProfile(config, provider, accessToken);
        const user = upsertOAuthUser(provider, profile);

        const token = jwt.sign(
            { id: user.id, username: profile.display_name },
            process.env.JWT_SECRET,
            { expiresIn: '15m' }
        );

        const refreshToken = crypto.randomBytes(40).toString('hex');
        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
        db.prepare('INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)').run(refreshToken, user.id, expiresAt);

        res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: 15 * 60 * 1000 });
        res.cookie('refreshToken', refreshToken, { httpOnly: true, sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 });
        res.redirect('/bat-computer');
    } catch (err) {
        console.error(`Erreur OAuth ${provider}:`, err.message);
        res.redirect(`/auth/login?error=${encodeURIComponent(err.message)}`);
    }
});

async function exchangeCodeForToken(config, provider, code, codeVerifier) {
    const body = new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: config.clientId,
        client_secret: config.clientSecret,
        redirect_uri: `${process.env.APP_URL}/auth/callback/${provider}`,
        code,
        code_verifier: codeVerifier,
    });

    const response = await fetch(config.tokenUrl, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Accept': 'application/json',
        },
        body: body.toString(),
    });

    const data = await response.json();
    if (!data.access_token) throw new Error(`Token manquant: ${JSON.stringify(data)}`);
    return data.access_token;
}

async function fetchUserProfile(config, provider, accessToken) {
    const response = await fetch(config.userInfoUrl, {
        headers: {
            Authorization: `Bearer ${accessToken}`,
            // GitHub exige un User-Agent, sinon il retourne 403
            'User-Agent': 'batcave-security-app',
            Accept: 'application/json',
        },
    });

    const data = await response.json();

    if (provider === 'github') {
        // GitHub peut retourner email: null si l'utilisateur l'a mis en privé.
        // Dans ce cas il faut appeler /user/emails séparément.
        let email = data.email;
        if (!email) {
            const emailRes = await fetch('https://api.github.com/user/emails', {
                headers: {
                    Authorization: `Bearer ${accessToken}`,
                    'User-Agent': 'batcave-security-app',
                    Accept: 'application/json',
                },
            });
            const emails = await emailRes.json();
            const primary = emails.find(e => e.primary && e.verified);
            email = primary?.email ?? null;
        }
        return { id: String(data.id), email, display_name: data.login };
    }

    if (provider === 'google') {
        return { id: data.sub, email: data.email, display_name: data.name };
    }

    if (provider === 'discord') {
        return { id: data.id, email: data.email, display_name: data.username };
    }

    throw new Error(`Mapping de profil manquant pour ${provider}`);
}

function upsertOAuthUser(provider, profile) {
    // Cherche si ce compte OAuth existe déjà
    const existing = db.prepare(
        'SELECT u.* FROM users u JOIN oauth_accounts o ON u.id = o.user_id WHERE o.provider = ? AND o.provider_id = ?'
    ).get(provider, profile.id);

    if (existing) {
        // Met à jour email/display_name au cas où ils auraient changé chez le provider
        db.prepare(
            'UPDATE oauth_accounts SET email = ?, display_name = ? WHERE provider = ? AND provider_id = ?'
        ).run(profile.email, profile.display_name, provider, profile.id);
        return existing;
    }

    // Crée un nouvel utilisateur (sans mot de passe ni 2FA, c'est une identité OAuth)
    const username = `${provider}_${profile.id}`;
    db.prepare('INSERT OR IGNORE INTO users (username) VALUES (?)').run(username);
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    db.prepare(
        'INSERT INTO oauth_accounts (user_id, provider, provider_id, email, display_name) VALUES (?, ?, ?, ?, ?)'
    ).run(user.id, provider, profile.id, profile.email, profile.display_name);

    return user;
}

module.exports = router;

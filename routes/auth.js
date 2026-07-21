const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const path = require('path');
const { authenticator } = require('@otplib/preset-v11');
const qrcode = require('qrcode');
const db = require('../config/db');
const checkJWT = require('../middlewares/checkAuthJwt');

const router = express.Router();

router.get('/login', (req, res) => {
    res.sendFile(path.resolve(__dirname, '..', 'views', 'login.html'));
});

router.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
        return res.status(401).json({ message: 'Identifiants incorrects.' });
    }

    if (user.two_factor_enabled === 0) {
        return res.status(403).json({ message: 'Vous devez activer la 2FA avant de pouvoir vous connecter.' });
    }

    return res.status(200).json({ requires2FA: true, username: user.username });
});

router.post('/refresh', (req, res) => {
    const cookies = req.headers.cookie || '';
    const refreshToken = cookies.split(';').find(c => c.trim().startsWith('refreshToken='))?.split('=')[1];
    if (!refreshToken) return res.status(401).json({ message: 'Refresh token manquant.' });

    const stored = db.prepare('SELECT * FROM refresh_tokens WHERE token = ?').get(refreshToken);
    if (!stored || new Date(stored.expires_at) < new Date()) {
        return res.status(401).json({ message: 'Refresh token invalide ou expiré.' });
    }

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(stored.user_id);
    const accessToken = jwt.sign(
        { id: user.id, username: user.username },
        process.env.JWT_SECRET,
        { expiresIn: '15m' }
    );

    res.cookie('token', accessToken, { httpOnly: true, sameSite: 'strict', maxAge: 15 * 60 * 1000 });
    res.status(200).json({ message: 'Token rafraîchi.' });
});

router.post('/logout', (req, res) => {
    const refreshToken = req.headers.cookie?.split(';').find(c => c.trim().startsWith('refreshToken='))?.split('=')[1];
    if (refreshToken) {
        db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
    }
    res.clearCookie('token');
    res.clearCookie('refreshToken');
    res.json({ message: 'Déconnexion et révocation réussies.' });
});

router.post('/change-password', checkJWT, async (req, res) => {
    const { oldPassword, newPassword } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);

    if (!(await bcrypt.compare(oldPassword, user.password_hash))) {
        return res.status(401).json({ message: 'Ancien mot de passe incorrect.' });
    }

    const anssiRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[\W_]).{12,}$/;
    if (!anssiRegex.test(newPassword)) {
        return res.status(400).json({
            message: 'Le mot de passe doit contenir au moins 12 caractères, 1 majuscule, 1 minuscule, 1 chiffre et 1 caractère spécial.'
        });
    }

    const hash = await bcrypt.hash(newPassword, 10);
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hash, req.user.id);
    res.json({ message: 'Mot de passe modifié avec succès.' });
});

router.post('/register', async (req, res) => {
    const { username, password } = req.body;
    if (password.length > 8) {
        return res.status(400).send("Erreur : le mot de passe doit comporter au maximum 8 caractères.");
    }
    const usernameTrimmed = username.trim();
    const hash = await bcrypt.hash(password.trim(), 10);
    try {
        if (db.prepare("SELECT 1 FROM users WHERE username = ?").get(usernameTrimmed)) {
            return res.status(409).send("Erreur : l'utilisateur existe déjà.");
        }
        db.prepare("INSERT INTO users (username, password_hash) VALUES (?, ?)").run(usernameTrimmed, hash);
        res.status(201).send("Utilisateur créé avec succès !");
    } catch (err) {
        res.status(500).send(`Erreur : impossible de créer l'utilisateur. ${err.message}`);
    }
});

router.post('/2fa/setup', checkJWT, async (req, res) => {
    const secret = authenticator.generateSecret();
    const uri = authenticator.keyuri(req.user.username, 'Batcave', secret);

    db.prepare('UPDATE users SET two_factor_secret = ? WHERE id = ?').run(secret, req.user.id);

    const qrCode = await qrcode.toDataURL(uri);
    res.json({ qrCode, secret });
});

router.post('/verify-2fa', (req, res) => {
    const { username, code } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    if (!user || !user.two_factor_secret)
        return res.status(401).json({ message: 'Utilisateur invalide.' });

    if (!authenticator.verify({ token: code, secret: user.two_factor_secret }))
        return res.status(401).json({ message: 'Code invalide ou expiré.' });

    const accessToken = jwt.sign(
        { id: user.id, username: user.username },
        process.env.JWT_SECRET,
        { expiresIn: '15m' }
    );

    const refreshToken = crypto.randomBytes(40).toString('hex');
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    db.prepare('INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)').run(refreshToken, user.id, expiresAt);

    res.cookie('token', accessToken, { httpOnly: true, sameSite: 'strict', maxAge: 15 * 60 * 1000 });
    res.cookie('refreshToken', refreshToken, { httpOnly: true, sameSite: 'strict', maxAge: 7 * 24 * 60 * 60 * 1000 });
    res.status(200).json({ message: 'Authentification complète.' });
});

router.post('/2fa/confirm', checkJWT, (req, res) => {
    const { code } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);

    if (!user.two_factor_secret)
        return res.status(400).json({ message: 'Aucun secret 2FA en attente.' });

    if (!authenticator.verify({ token: code, secret: user.two_factor_secret }))
        return res.status(401).json({ message: 'Code invalide ou expiré.' });

    db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(req.user.id);
    res.json({ message: '2FA activée avec succès.' });
});

module.exports = router;

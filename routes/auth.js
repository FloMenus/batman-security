const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const db = require('../config/db');

const router = express.Router();

router.get('/login', (req, res) => {
    res.sendFile(path.resolve(__dirname, '..', 'views', 'login.html'));
});

router.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
        return res.status(401).redirect('/auth/login');
    }
    req.session.regenerate((err) => {
        if (err) return res.status(500).send('Erreur serveur.');
        req.session.user = { id: user.id, username: user.username };
        req.session.save((err) => {
            if (err) return res.status(500).send('Erreur serveur.');
            res.redirect('/bat-computer');
        });
    });
});

router.get('/logout', (req, res) => {
    req.session.destroy(() => {
        res.clearCookie('bat_identity');
        res.redirect('/auth/login');
    });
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

module.exports = router;

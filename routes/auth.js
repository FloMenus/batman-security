const express = require('express');
const bcrypt = require('bcrypt');
const db = require('../config/db');

const router = express.Router();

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

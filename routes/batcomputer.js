const express = require('express');
const path = require('path');
const db = require('../config/db');
const checkAuth = require('../middlewares/checkAuth');

const router = express.Router();

router.get('/api/me', checkAuth, (req, res) => {
    res.json({ id: req.user.id, username: req.user.username });
});

router.post('/api/reports', checkAuth, (req, res) => {
    const { content } = req.body;
    if (!content) return res.status(400).send("Le contenu du rapport est requis.");
    try {
        db.prepare("INSERT INTO reports (content, user_id) VALUES (?, ?)").run(content, req.user.id);
        res.status(201).send("Rapport enregistré.");
    } catch (err) {
        res.status(500).send(`Erreur : impossible d'enregistrer le rapport. ${err.message}`);
    }
});

router.get('/api/secrets', checkAuth, (req, res) => {
    res.sendFile(path.resolve(__dirname, '..', 'config', 'secrets.json'));
});

router.get('/bat-computer', checkAuth, (req, res) => {
    res.sendFile(path.resolve(__dirname, '..', 'views', 'bat-computer.html'));
});

module.exports = router;

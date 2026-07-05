const express = require('express');
const path = require('path');
const db = require('../config/db');
const isAuthenticated = require('../middlewares/authCheck');

const router = express.Router();

router.get('/api/me', isAuthenticated, (req, res) => {
    res.json({ id: req.session.user.id, username: req.session.user.username });
});

router.post('/api/reports', isAuthenticated, (req, res) => {
    const { content } = req.body;
    if (!content) return res.status(400).send("Le contenu du rapport est requis.");
    try {
        db.prepare("INSERT INTO reports (content, user_id) VALUES (?, ?)").run(content, req.session.user.id);
        res.status(201).send("Rapport enregistré.");
    } catch (err) {
        res.status(500).send(`Erreur : impossible d'enregistrer le rapport. ${err.message}`);
    }
});

router.get('/api/secrets', isAuthenticated, (req, res) => {
    res.sendFile(path.resolve(__dirname, '..', 'config', 'secrets.json'));
});

router.get('/bat-computer', isAuthenticated, (req, res) => {
    res.sendFile(path.resolve(__dirname, '..', 'views', 'bat-computer.html'));
});

module.exports = router;

const express = require("express");
const bcrypt = require("bcrypt");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(express.static("public"));

// == Middlewares ==

const checkAuth = async (req, res, next) => {
  // Récupère l'en-tête pour la vérifier avant d'atteindre les routes protégées
  const authHeader = req.headers.authorization

  if (!authHeader || !authHeader.startsWith('Basic ')) {
    // Ajoute l'en-tête pour demander au navigateur d'ouvrir la fenêtre de connexion
    res.setHeader('WWW-Authenticate', 'Basic realm="Administration"')
    return res.status(401).send('Authentification requise')
  }
  // Décodage du Base64
  const base64 = authHeader.split(' ')[1]
  const [username, password] = Buffer.from(base64, 'base64')
    .toString()
    .split(':')

  // Vérification en BDD 
  const user = db
    .prepare('SELECT * FROM users WHERE username = ?')
    .get(username)
  // Comparaison des mots de passe avec bcrypt
  if (user && (await bcrypt.compare(password, user.password_hash))) {
    req.user = user // On conserve l'utilisateur dans la requête, si besoin
    next()
  } else {
    return res.status(401).send('Identifiants invalides')
  }
}

// == Routes ==

// Register
app.post("/register", async (req, res) => {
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
        const insert = db.prepare(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        );
        insert.run(usernameTrimmed, hash);
        res.status(201).send("Utilisateur créé avec succès !");
    } catch (err) {
        res.status(500).send(`Erreur : impossible de créer l'utilisateur. ${err.message}`);
    }
});

// Get secrets
app.get("/api/secrets", checkAuth, (req, res) => {
    res.sendFile(__dirname + "/api/secrets.json");
});

app.get("/bat-computer", checkAuth, (req, res) => {
    res.sendFile(__dirname + "/private/bat-computer.html");
});
        

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Serveur démarré sur http://localhost:${PORT}`);
});
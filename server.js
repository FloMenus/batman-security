require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const authRouter = require('./routes/auth');
const oauthRouter = require('./routes/oauth');
const batcomputerRouter = require('./routes/batcomputer');

const app = express();
app.use(helmet());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

app.use('/auth', authRouter);
app.use('/api/auth', authRouter);
app.use('/auth', oauthRouter);
app.use('/', batcomputerRouter);

const PORT = process.env.PORT;
app.listen(PORT, () => {
    console.log(`Serveur démarré sur http://localhost:${PORT}`);
});

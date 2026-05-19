const express = require('express')
const bcrypt = require('bcrypt')
const db = require('./db')

const app = express()
app.use(express.json())
app.use(express.static('public'))

const PORT = 3000
app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`)
})

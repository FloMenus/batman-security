async function fetchWithRetry(url, options = {}) {
  let response = await fetch(url, options);

  if (response.status === 401) {
    console.warn("JWT expiré. Tentative de rafraîchissement automatique...");
    const refreshResponse = await fetch('/api/auth/refresh', { method: 'POST' });

    if (refreshResponse.ok) {
      console.log("Nouveau JWT obtenu ! Rejeu de la requête initiale.");
      response = await fetch(url, options);
    } else {
      console.error("Le Refresh Token est également invalide ou révoqué.");
      window.location.href = '/auth/login';
      return null;
    }
  }
  return response;
}

async function loadData() {
  fetchWithRetry('/api/me')
    .then(res => { if (res) return res.json(); })
    .then(data => {
      if (data) document.getElementById('welcome').innerText = `Bienvenue, Justicier ${data.username}`;
    })
    .catch(err => console.error("Erreur d'affichage :", err));

  fetchWithRetry('/api/secrets')
    .then(res => { if (res) return res.json(); })
    .then(secrets => {
      if (!secrets) return;
      const container = document.getElementById('secrets');
      secrets.forEach(secret => {
        const card = document.createElement('div');
        card.className = 'card p-3';
        card.style.width = '18rem';
        card.innerHTML = `
          <div class="card-body">
            <h5 class="card-title">${secret.name}</h5>
            <p class="card-text">${secret.desc}</p>
          </div>
        `;
        container.appendChild(card);
      });
    })
    .catch(err => console.error("Erreur d'affichage :", err));
}

loadData();

document.getElementById('reload-btn').addEventListener('click', () => {
  document.getElementById('welcome').innerText = '';
  document.getElementById('secrets').innerHTML = '';
  loadData();
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  await fetch('/api/auth/logout', { method: 'POST' });
  window.location.href = '/auth/login';
});

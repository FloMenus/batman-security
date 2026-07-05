fetch('/api/me')
  .then(res => res.json())
  .then(data => {
    document.getElementById('welcome').textContent = `Bienvenue, Justicier ${data.username}`;
  });

fetch('/api/secrets')
  .then(res => res.json())
  .then(secrets => {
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
  });

const username = prompt("Nom d'utilisateur :");
const password = prompt("Mot de passe :");

const headers = new Headers();
// btoa is equivalent for base64 encoding in the browser
headers.set('Authorization', 'Basic ' + btoa(username + ':' + password));

fetch('/api/me', { headers })
  .then(res => res.json())
  .then(data => {
    document.getElementById('welcome').textContent = `Bienvenue, Justicier ${data.username}`;
  });

fetch('/api/secrets', { headers })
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

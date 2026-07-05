fetch('/api/me')
  .then(res => res.json())
  .then(data => {
    document.getElementById('welcome').textContent = `Bienvenue, Justicier ${data.username}`;
  });

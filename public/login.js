let pendingUsername = null;

const errorParam = new URLSearchParams(window.location.search).get('error');
if (errorParam) {
  const messages = {
    access_denied: 'Connexion annulée.',
    oauth_failed: 'Erreur lors de la connexion OAuth. Réessayez.',
  };
  document.getElementById('login-error').textContent = messages[errorParam] ?? `Erreur : ${errorParam}`;
}

document.getElementById('login-form').onsubmit = async e => {
  e.preventDefault();
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  const error = document.getElementById('login-error');

  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });

  const data = await res.json();

  if (res.status === 403) {
    error.textContent = data.message;
    return;
  }

  if (!res.ok) {
    error.textContent = 'Identifiants incorrects.';
    return;
  }

  if (data.requires2FA) {
    pendingUsername = data.username;
    document.getElementById('step-login').style.display = 'none';
    document.getElementById('step-totp').style.display = 'block';
  }
};

document.getElementById('totp-form').onsubmit = async e => {
  e.preventDefault();
  const code = document.getElementById('totp-code').value;
  const error = document.getElementById('totp-error');

  const res = await fetch('/api/auth/verify-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: pendingUsername, code })
  });

  if (!res.ok) {
    const data = await res.json();
    error.textContent = data.message;
    return;
  }

  window.location.href = '/bat-computer';
};

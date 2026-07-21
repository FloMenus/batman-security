document.getElementById('change-password-form').onsubmit = async e => {
  e.preventDefault();
  const oldPassword = document.getElementById('oldPassword').value;
  const newPassword = document.getElementById('newPassword').value;
  const message = document.getElementById('message');

  const response = await fetch('/api/auth/change-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ oldPassword, newPassword })
  });

  const data = await response.json();
  message.style.color = response.ok ? 'green' : 'red';
  message.textContent = data.message;
};

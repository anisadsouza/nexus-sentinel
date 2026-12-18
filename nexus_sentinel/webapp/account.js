// Signed-in user, role-based display and sign-out. Loaded before app.js.
// Hiding controls here is only for clarity: the server checks every request.
(function () {
  const originalFetch = window.fetch.bind(window);
  window.fetch = async (...args) => {
    const response = await originalFetch(...args);
    if (response.status === 401) {
      const url = String(args[0] && args[0].url ? args[0].url : args[0]);
      if (!url.startsWith("/api/auth/")) {
        window.location.assign("/login");
      }
    }
    return response;
  };
})();

window.NS_ACCOUNT = { user: null, authEnabled: false };

async function loadAccount() {
  try {
    const response = await fetch("/api/auth/me");
    const data = await response.json();
    if (!response.ok) {
      window.location.assign("/login");
      return;
    }
    window.NS_ACCOUNT = { user: data.user, authEnabled: data.auth_enabled };
    document.body.dataset.role = data.user.role;
    renderAccountBar();
  } catch (_error) {
    /* offline: keep the cautious viewer layout */
  }
}

function renderAccountBar() {
  const bar = document.getElementById("account-bar");
  const { user, authEnabled } = window.NS_ACCOUNT;
  if (!bar || !authEnabled || !user) {
    return;
  }
  bar.hidden = false;
  bar.innerHTML = `
    <span>Signed in as <strong>${esc(user.username)}</strong> <span class="role-pill">${esc(user.role)}</span></span>
    <button type="button" class="secondary" id="account-password">Change password</button>
    <button type="button" class="secondary" id="account-signout">Sign out</button>
  `;
  document.getElementById("account-signout").addEventListener("click", async () => {
    await fetch("/api/auth/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    window.location.assign("/login");
  });
  document.getElementById("account-password").addEventListener("click", openPasswordDialog);
}

function openPasswordDialog() {
  let dialog = document.getElementById("password-dialog");
  if (!dialog) {
    dialog = document.createElement("dialog");
    dialog.id = "password-dialog";
    dialog.className = "plain-section password-dialog";
    dialog.innerHTML = `
      <form method="dialog" class="login-form" id="password-form">
        <h4>Change your password</h4>
        <label for="pw-current">Current password</label>
        <input id="pw-current" type="password" autocomplete="current-password" maxlength="256" required>
        <label for="pw-new">New password (at least 12 characters)</label>
        <input id="pw-new" type="password" autocomplete="new-password" minlength="12" maxlength="256" required>
        <label for="pw-repeat">Repeat new password</label>
        <input id="pw-repeat" type="password" autocomplete="new-password" maxlength="256" required>
        <p class="form-message muted" id="pw-message"></p>
        <div class="analyst-form">
          <button type="submit" id="pw-save">Change password</button>
          <button type="button" class="secondary" id="pw-cancel">Cancel</button>
        </div>
      </form>`;
    document.body.appendChild(dialog);
    dialog.querySelector("#pw-cancel").addEventListener("click", () => dialog.close());
    dialog.querySelector("#password-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const message = dialog.querySelector("#pw-message");
      const next = dialog.querySelector("#pw-new").value;
      if (next !== dialog.querySelector("#pw-repeat").value) {
        message.textContent = "The new passwords don't match.";
        message.className = "form-message error";
        return;
      }
      const response = await fetch("/api/auth/password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: dialog.querySelector("#pw-current").value, new_password: next }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        message.textContent = data.error || "Could not change the password.";
        message.className = "form-message error";
        return;
      }
      window.location.assign("/login");
    });
  }
  dialog.querySelectorAll("input").forEach((input) => { input.value = ""; });
  dialog.querySelector("#pw-message").textContent = "";
  dialog.showModal();
}

document.addEventListener("DOMContentLoaded", loadAccount);

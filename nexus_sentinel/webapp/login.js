// Sign-in page (no inline scripts: the CSP only allows files from this server).
(function () {
  const saved = window.localStorage.getItem("nexus-sentinel-theme");
  const dark = saved ? saved === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.body.dataset.theme = dark ? "dark" : "light";

  const form = document.getElementById("login-form");
  const message = document.getElementById("login-message");
  const submit = document.getElementById("login-submit");
  document.getElementById("login-username").focus();

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = document.getElementById("login-username").value.trim();
    const password = document.getElementById("login-password").value;
    if (!username || !password) {
      message.textContent = "Enter your user name and password.";
      message.className = "form-message error";
      return;
    }
    submit.disabled = true;
    message.textContent = "Signing in…";
    message.className = "form-message muted";
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(data.error || "Could not sign in.");
      }
      window.location.assign("/");
    } catch (error) {
      message.textContent = error.message;
      message.className = "form-message error";
      document.getElementById("login-password").value = "";
      submit.disabled = false;
    }
  });
})();

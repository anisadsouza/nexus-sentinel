// ---- Admin tab: users, learning from reviews, activity log (batch 6, step 5) ----
const adminPanel = document.getElementById("admin-results");
const adminTab = document.querySelector('[data-panel-target="admin-panel"]');

const ACTION_TEXT = {
  login: "Signed in",
  login_failed: "Failed sign-in",
  login_blocked: "Sign-in blocked (too many tries)",
  logout: "Signed out",
  denied: "Tried something not allowed",
  user_created: "Added a user",
  role_changed: "Changed a role",
  user_disabled: "Blocked a user",
  user_enabled: "Unblocked a user",
  password_reset: "Reset a password",
  password_changed: "Changed a password",
  review_added: "Reviewed a result",
  review_retracted: "Undid a review",
  watch_added: "Started watching a website",
  watch_removed: "Stopped watching a website",
  alerts_read_all: "Marked all alerts read",
  feed_refresh: "Updated phishing lists",
  job_created: "Started a list check",
  job_cancelled: "Cancelled a list check",
  export: "Downloaded data",
  learning_started: "Started learning from reviews",
  learning_finished: "Finished learning from reviews",
  learning_reset: "Went back to the original weights",
};
const ROLE_TEXT = {
  viewer: "Viewer: checks links and reads results",
  analyst: "Analyst: also reviews, saves, runs lists and exports",
  admin: "Admin: also manages people, lists and learning",
};

if (adminTab) {
  adminTab.addEventListener("click", () => loadAdmin());
}

async function adminPost(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  const data = await response.json().catch(() => ({}));
  return { ok: response.ok, status: response.status, data };
}

async function loadAdmin() {
  if (!adminPanel) {
    return;
  }
  adminPanel.innerHTML = buildEmptyStateCard("Admin", "", "Loading…", true);
  try {
    const [users, audit, feedback] = await Promise.all(
      ["/api/admin/users", "/api/admin/audit?limit=200", "/api/feedback?limit=1"].map((url) => fetch(url).then((r) => r.json().then((d) => ({ ok: r.ok, d }))))
    );
    if (!users.ok) {
      throw new Error(users.d.error || "Could not load users.");
    }
    renderAdmin(users.d, audit.ok ? audit.d : { entries: [], chain: {} }, feedback.ok ? feedback.d.learning || {} : {});
  } catch (error) {
    adminPanel.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

function renderAdmin(usersData, auditData, learning) {
  const me = (window.NS_ACCOUNT.user || {}).username;
  const users = usersData.users || [];
  const roleOptions = (selected) => ["viewer", "analyst", "admin"].map((role) => `<option value="${role}"${role === selected ? " selected" : ""}>${role}</option>`).join("");
  const chain = auditData.chain || {};
  adminPanel.innerHTML = `
    <div class="admin-grid">
    <article class="plain-section">
      <h4>People</h4>
      ${
        usersData.auth_enabled
          ? "<p>Everyone must sign in. Each person only sees the buttons their role allows.</p>"
          : '<p class="form-message error">Sign-in is off: anyone who can open this page is treated as an admin. Add the first admin below to switch sign-in on (you will then be asked to sign in).</p>'
      }
      <ul class="plain-footnote">${Object.values(ROLE_TEXT).map((text) => `<li>${esc(text)}</li>`).join("")}</ul>
      ${
        users.length
          ? `<div class="batch-table-wrap"><table class="batch-table">
              <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>New password</th><th></th></tr></thead>
              <tbody>${users
                .map((user) => {
                  const self = user.username === me;
                  return `<tr data-user="${esc(user.username)}">
                    <td>${esc(user.username)}${self ? ' <span class="muted">(you)</span>' : ""}</td>
                    <td><select class="admin-role" aria-label="Role for ${esc(user.username)}"${self ? " disabled" : ""}>${roleOptions(user.role)}</select></td>
                    <td><span class="risk-pill ${user.disabled ? "status-phishing" : "status-safe"}">${user.disabled ? "Blocked" : "Active"}</span></td>
                    <td>${esc(user.last_login ? formatTimestamp(user.last_login) : "Never")}</td>
                    <td><input class="admin-password" type="password" autocomplete="new-password" maxlength="256" placeholder="At least 12 characters" aria-label="New password for ${esc(user.username)}">
                        <button type="button" class="secondary admin-reset">Set</button></td>
                    <td>${self ? "" : `<button type="button" class="secondary admin-toggle" data-disabled="${user.disabled ? "0" : "1"}">${user.disabled ? "Unblock" : "Block"}</button>`}</td>
                  </tr>`;
                })
                .join("")}</tbody></table></div>`
          : ""
      }
      <form id="admin-create" class="analyst-form">
        <input id="admin-new-name" type="text" maxlength="63" placeholder="User name" aria-label="New user name" autocapitalize="none" required>
        <select id="admin-new-role" aria-label="Role">${roleOptions(users.length ? "viewer" : "admin")}</select>
        <input id="admin-new-password" type="password" autocomplete="new-password" maxlength="256" placeholder="Password (12+ characters)" aria-label="Password" required>
        <button type="submit">Add person</button>
      </form>
      <p class="form-message muted" id="admin-message"></p>
    </article>

    <article class="plain-section">
      <h4>Learning from reviews</h4>
      <p>${
        learning.active
          ? `The checker currently uses weights learned from <strong>${esc(learning.examples)}</strong> reviews.`
          : "The checker uses its original weights."
      } Learning needs reviews of at least 30 websites (10 phishing, 10 safe). New weights are only used if they predict reviews of other websites better than the current ones.</p>
      <div class="analyst-form">
        <button type="button" id="admin-learn">Learn from reviews now</button>
        ${learning.active ? '<button type="button" class="secondary" id="admin-learn-reset">Go back to the original weights</button>' : ""}
      </div>
      <p class="form-message muted" id="admin-learn-message"></p>
    </article>

    <article class="plain-section">
      <h4>Activity log</h4>
      <p>${
        chain.ok === false
          ? `<span class="audit-broken">Warning: the log was changed outside Nexus Sentinel at entry ${esc(chain.broken_at)}.</span>`
          : `<span class="audit-ok">Log intact (${esc(chain.entries || 0)} entries).</span> Each entry is linked to the one before, so later edits would show up here.`
      }</p>
      ${
        (auditData.entries || []).length
          ? `<div class="batch-table-wrap"><table class="batch-table">
              <thead><tr><th>When</th><th>Who</th><th>What</th><th>On</th><th>Details</th></tr></thead>
              <tbody>${auditData.entries
                .map(
                  (entry) => `<tr>
                    <td>${esc(formatTimestamp(entry.at))}</td>
                    <td>${esc(entry.username)}${entry.role ? ` <span class="muted">${esc(entry.role)}</span>` : ""}</td>
                    <td>${esc(ACTION_TEXT[entry.action] || entry.action)}</td>
                    <td>${esc(entry.target)}</td>
                    <td>${esc(entry.detail)}</td>
                  </tr>`
                )
                .join("")}</tbody></table></div>`
          : '<p class="muted">Nothing recorded yet.</p>'
      }
    </article>
    </div>
  `;

  const show = (result, okText) => {
    const message = document.getElementById("admin-message");  // looked up again: the panel may have been redrawn
    message.textContent = result.ok ? okText : result.data.error || "Something went wrong.";
    message.className = `form-message ${result.ok ? "success" : "error"}`;
  };
  const afterChange = (result, okText) => {
    if (result.ok && !window.NS_ACCOUNT.authEnabled && result.data.auth_enabled) {
      window.location.assign("/login");  // first user added: sign-in is now on
      return;
    }
    if (result.ok) {
      loadAdmin().then(() => show(result, okText));
    } else {
      show(result, okText);
    }
  };

  document.getElementById("admin-create").addEventListener("submit", async (event) => {
    event.preventDefault();
    const result = await adminPost("/api/admin/users", {
      username: document.getElementById("admin-new-name").value,
      role: document.getElementById("admin-new-role").value,
      password: document.getElementById("admin-new-password").value,
    });
    afterChange(result, "Added. Give them their password in person or by a separate channel.");
  });
  adminPanel.querySelectorAll("tr[data-user]").forEach((row) => {
    const username = row.dataset.user;
    const role = row.querySelector(".admin-role");
    role.addEventListener("change", async () => afterChange(await adminPost("/api/admin/users/update", { username, role: role.value }), `Role changed for ${username}.`));
    row.querySelector(".admin-reset").addEventListener("click", async () => {
      const password = row.querySelector(".admin-password").value;
      afterChange(await adminPost("/api/admin/users/update", { username, password }), `Password set for ${username}; they were signed out.`);
    });
    const toggle = row.querySelector(".admin-toggle");
    if (toggle) {
      toggle.addEventListener("click", async () =>
        afterChange(await adminPost("/api/admin/users/update", { username, disabled: toggle.dataset.disabled === "1" }), "Saved.")
      );
    }
  });
  const learnMessage = document.getElementById("admin-learn-message");
  document.getElementById("admin-learn").addEventListener("click", async (event) => {
    event.currentTarget.disabled = true;
    const result = await adminPost("/api/admin/learn-weights", {});
    learnMessage.textContent = result.status === 202
      ? "Learning in the background. The result appears in the activity log in a minute; reopen this tab."
      : result.data.error || "Could not start.";
    learnMessage.className = `form-message ${result.ok ? "success" : "error"}`;
  });
  const reset = document.getElementById("admin-learn-reset");
  if (reset) {
    reset.addEventListener("click", async () => {
      const result = await adminPost("/api/admin/learn-weights", { reset: true });
      learnMessage.textContent = result.ok ? "Back to the original weights." : result.data.error || "Could not reset.";
      learnMessage.className = `form-message ${result.ok ? "success" : "error"}`;
    });
  }
}

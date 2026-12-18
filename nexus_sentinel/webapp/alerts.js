// ---- Alerts, watchlist and public phishing lists (batch 6) ----
// Loaded after app.js and campaigns.js; uses esc(), formatTimestamp() and buildEmptyStateCard().
const alertsPanel = document.getElementById("alerts-results");
const alertsTab = document.querySelector('[data-panel-target="alerts-panel"]');
const alertsBadge = document.getElementById("alerts-badge");

const SEVERITY_TEXT = { high: "Urgent", warning: "Check soon", info: "For your information" };
const SEVERITY_CLASS = { high: "status-phishing", warning: "status-suspicious", info: "status-safe" };
const FEED_STATE_TEXT = { fresh: "Up to date", stale: "Out of date", "never loaded": "Not loaded yet" };

if (alertsTab) {
  alertsTab.addEventListener("click", () => loadAlerts());
}
refreshAlertBadge();
setInterval(refreshAlertBadge, 60000);

async function postJson(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  const data = await response.json().catch(() => ({}));
  return { ok: response.ok, status: response.status, data };
}

async function refreshAlertBadge() {
  if (!alertsBadge) {
    return;
  }
  try {
    const response = await fetch("/api/alerts?unread=1");
    const data = await response.json();
    setAlertBadge(response.ok ? data.unread : 0);
  } catch (_error) {
    setAlertBadge(0);
  }
}

function setAlertBadge(count) {
  alertsBadge.hidden = !count;
  alertsBadge.textContent = count > 99 ? "99+" : String(count || "");
  alertsBadge.setAttribute("aria-label", `${count} unread alerts`);
}

async function loadAlerts() {
  if (!alertsPanel) {
    return;
  }
  alertsPanel.innerHTML = buildEmptyStateCard("Alerts", "", "Loading alerts…", true);
  try {
    const [alertsResponse, feedsResponse] = await Promise.all([fetch("/api/alerts"), fetch("/api/feeds")]);
    const alertsData = await alertsResponse.json();
    const feedsData = await feedsResponse.json();
    if (!alertsResponse.ok) {
      throw new Error(alertsData.error || "Could not load alerts.");
    }
    renderAlerts(alertsData, feedsResponse.ok ? feedsData : { feeds: [], matches: [] });
    setAlertBadge(alertsData.unread);
  } catch (error) {
    alertsPanel.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

function renderAlerts(alertsData, feedsData) {
  const alerts = alertsData.alerts || [];
  const list = alerts.length
    ? `<ul class="alert-list">${alerts
        .map(
          (alert) => `<li class="alert-item${alert.read ? "" : " is-unread"}">
            <div class="alert-item-head">
              <span class="risk-pill ${SEVERITY_CLASS[alert.severity] || "status-safe"}">${esc(SEVERITY_TEXT[alert.severity] || alert.severity)}</span>
              <strong>${esc(alert.title)}</strong>
              <span class="muted alert-time">${esc(formatTimestamp(alert.created_at))}</span>
            </div>
            <p>${esc(alert.detail)}</p>
            ${alert.read ? "" : `<button type="button" class="secondary alert-read needs-analyst" data-alert-id="${esc(alert.id)}">Mark as read</button>`}
          </li>`
        )
        .join("")}</ul>`
    : '<p class="empty-hint">No alerts yet. Add websites to your watchlist below to be told when they change.</p>';

  const watch = alertsData.watchlist || [];
  const feeds = feedsData.feeds || [];
  const matches = feedsData.matches || [];

  alertsPanel.innerHTML = `
    <article class="plain-section">
      <div class="alert-section-head">
        <h4>Latest alerts${alertsData.unread ? ` (${esc(alertsData.unread)} new)` : ""}</h4>
        ${alertsData.unread ? '<button type="button" class="secondary needs-analyst" id="alerts-read-all">Mark all as read</button>' : ""}
      </div>
      ${list}
      <p class="plain-footnote">${alertsData.webhook ? "Alerts are also sent to your configured webhook." : "Tip: an administrator can also send alerts to another system with a webhook (see the README)."}</p>
    </article>

    <article class="plain-section">
      <h4>Websites you watch</h4>
      <p>We'll alert you when a watched website's result, server address or security certificate changes the next time it's checked.</p>
      <form id="watch-form" class="analyst-form needs-analyst">
        <input id="watch-domain" type="text" maxlength="300" placeholder="example.com" aria-label="Website to watch" required>
        <input id="watch-note" type="text" maxlength="300" placeholder="Why? (optional)" aria-label="Why? (optional)">
        <button type="submit">Watch</button>
      </form>
      <p class="form-message muted" id="watch-message"></p>
      ${
        watch.length
          ? `<ul class="watch-list">${watch
              .map(
                (item) => `<li><strong>${esc(item.domain)}</strong>${item.note ? ` <span class="muted">${esc(item.note)}</span>` : ""}
                  <button type="button" class="secondary watch-remove needs-analyst" data-domain="${esc(item.domain)}">Stop watching</button></li>`
              )
              .join("")}</ul>`
          : '<p class="muted">You aren\'t watching any websites yet.</p>'
      }
    </article>

    <article class="plain-section">
      <div class="alert-section-head">
        <h4>Public phishing lists</h4>
        <button type="button" class="secondary needs-admin" id="feeds-refresh">Update now</button>
      </div>
      <p>We regularly download public lists of reported phishing links (OpenPhish and PhishTank). A link being listed counts as one clue, not proof: lists can contain mistakes, and an out-of-date list is ignored.</p>
      <p class="form-message muted" id="feeds-message"></p>
      ${
        feeds.length
          ? `<div class="batch-table-wrap"><table class="batch-table">
              <thead><tr><th>List</th><th>Status</th><th>Links listed</th><th>Last updated</th><th>Problem</th></tr></thead>
              <tbody>${feeds
                .map(
                  (feed) => `<tr>
                    <td>${esc(feed.name)}</td>
                    <td><span class="risk-pill ${feed.state === "fresh" ? "status-safe" : "status-suspicious"}">${esc(FEED_STATE_TEXT[feed.state] || feed.state)}</span></td>
                    <td>${esc(Number(feed.listed_urls || 0).toLocaleString())}</td>
                    <td>${esc(feed.last_success ? formatTimestamp(feed.last_success) : "Never")}</td>
                    <td>${esc(feed.last_error || "")}</td>
                  </tr>`
                )
                .join("")}</tbody></table></div>`
          : ""
      }
      <h4>Your checked links that appear on these lists</h4>
      ${
        matches.length
          ? `<div class="batch-table-wrap"><table class="batch-table">
              <thead><tr><th>Link</th><th>Our result</th><th>Listed by</th><th>First listed</th></tr></thead>
              <tbody>${matches
                .map(
                  (match) => `<tr>
                    <td>${esc(match.url)}</td>
                    <td><span class="risk-pill status-${esc(match.classification)}">${esc(humanVerdictTitle(match.classification))}</span>${match.missed ? ' <span class="muted">please review</span>' : ""}</td>
                    <td>${esc((match.sources || []).join(", "))}</td>
                    <td>${esc(formatTimestamp(match.first_listed))}</td>
                  </tr>`
                )
                .join("")}</tbody></table></div>`
          : '<p class="muted">None of your recently checked links are on the lists.</p>'
      }
    </article>
  `;

  alertsPanel.querySelectorAll(".alert-read").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      await postJson("/api/alerts/read", { id: Number(button.dataset.alertId) });
      loadAlerts();
    });
  });
  const readAll = document.getElementById("alerts-read-all");
  if (readAll) {
    readAll.addEventListener("click", async () => {
      readAll.disabled = true;
      await postJson("/api/alerts/read", {});
      loadAlerts();
    });
  }
  document.getElementById("watch-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = document.getElementById("watch-message");
    const result = await postJson("/api/watchlist", {
      domain: document.getElementById("watch-domain").value,
      note: document.getElementById("watch-note").value,
    });
    if (!result.ok) {
      message.textContent = result.data.error || "Could not add the website.";
      message.className = "form-message error";
      return;
    }
    loadAlerts();
  });
  alertsPanel.querySelectorAll(".watch-remove").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      await postJson("/api/watchlist/remove", { domain: button.dataset.domain });
      loadAlerts();
    });
  });
  document.getElementById("feeds-refresh").addEventListener("click", async (event) => {
    const button = event.currentTarget;
    const message = document.getElementById("feeds-message");
    button.disabled = true;
    const result = await postJson("/api/feeds/refresh", {});
    message.textContent = result.status === 202
      ? "Updating the lists in the background. This can take a minute; reopen this tab to see the result."
      : result.status === 409
        ? "An update is already running."
        : result.data.error || "Could not start the update.";
    message.className = `form-message ${result.ok ? "success" : "muted"}`;
    setTimeout(() => { button.disabled = false; }, 5000);
  });
}

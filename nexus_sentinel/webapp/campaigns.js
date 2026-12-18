// Plain names for the evidence kinds and timeline events the graph reports.
const KIND_TEXT = {
  ip: "server address", nameserver: "name server", mail_server: "mail server", tls_certificate: "security certificate",
  registrar: "registrar", dom_simhash: "page template", favicon: "site icon", form_collector: "where form data goes",
  tracking_id: "tracking ID", telegram_bot: "Telegram bot", landing_domain: "redirect destination", brand_target: "brand imitated",
};
const EVENT_TEXT = {
  first_seen: "First checked", verdict_changed: "Result changed", page_online: "Page back online", page_offline: "Page went offline",
  campaign_started: "Group started", domain_joined: "Website joined", new_target_brand: "New brand imitated",
};
function kindText(kind) {
  return KIND_TEXT[kind] || String(kind || "").replaceAll("_", " ");
}
function eventText(type) {
  const value = String(type || "");
  if (EVENT_TEXT[value]) {
    return EVENT_TEXT[value];
  }
  return value.endsWith("_changed") ? `${sentenceCase(kindText(value.slice(0, -8)))} changed` : value.replaceAll("_", " ");
}

// Campaigns tab: evidence-based infrastructure campaigns, explanations,
// timelines, domain history and a relationship graph.
// Relies on helpers defined in app.js (esc, buildEmptyStateCard,
// formatTimestamp, sentenceCase, statusClass, buildFactItem).

const campaignsPanel = document.getElementById("campaigns-results");
const campaignsTab = document.querySelector('[data-panel-target="campaigns-panel"]');
const domainLookupForm = document.getElementById("domain-lookup-form");
const domainLookupInput = document.getElementById("domain-lookup-input");
const SVG_NS = "http://www.w3.org/2000/svg";
const EVIDENCE_COLORS = {
  telegram_bot: "#dc2626",
  tracking_id: "#db2777",
  form_collector: "#ea580c",
  tls_certificate: "#7c3aed",
  landing_domain: "#2563eb",
  redirect_via: "#0284c7",
  nameserver: "#0891b2",
  dom_simhash: "#65a30d",
  favicon: "#ca8a04",
  ip: "#475569",
  script_host: "#9333ea",
  mail_server: "#64748b",
};

if (campaignsTab) {
  campaignsTab.addEventListener("click", () => loadCampaigns());
}
if (domainLookupForm) {
  domainLookupForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const domain = (domainLookupInput.value || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    if (domain) {
      loadDomainHistory(domain);
    }
  });
}

async function loadCampaigns() {
  if (!campaignsPanel) {
    return;
  }
  campaignsPanel.innerHTML = buildEmptyStateCard("Campaigns", "", "Building the relationship graph…", true);
  try {
    const response = await fetch("/api/campaigns");
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "Could not load campaigns.");
    }
    renderCampaignList(data.campaigns || [], data.overview || {});
  } catch (error) {
    campaignsPanel.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

function renderCampaignList(campaigns, overview) {
  if (!campaigns.length) {
    campaignsPanel.innerHTML = `<p class="empty-hint">No groups found yet. Groups appear after you check a list with “Thorough” and “Save the results” ticked, and some of the sites turn out to share the same setup.</p><div id="campaign-detail"></div>`;
    return;
  }
  const metrics = [
    ["Groups found", overview.campaigns || 0],
    ["Phishing groups", overview.phishing_campaigns || 0],
    ["Active in the last 14 days", overview.active_campaigns || 0],
    ["Websites in groups", overview.linked_domains || 0],
  ];
  const cards = campaigns.length
    ? campaigns
        .map(
          (campaign) => `
            <button type="button" class="campaign-card" data-campaign-id="${esc(campaign.id)}">
              <div class="campaign-card-head">
                <span class="risk-pill ${campaignToneClass(campaign.verdict)}">${esc(campaignVerdictShort(campaign.verdict))}</span>
                <span class="meta-pill">Urgency ${esc(campaign.priority ?? 0)}/100</span>
                <span class="meta-pill campaign-status-${esc(campaign.status || "unknown")}">${esc(campaignStatusText(campaign.status))}</span>
                <span class="meta-pill">${esc(campaign.size)} websites</span>
              </div>
              <p class="factor-title">${esc(campaign.domains.slice(0, 3).join(", "))}${campaign.domains.length > 3 ? ` +${campaign.domains.length - 3}` : ""}</p>
              <p class="factor-impact">They share: ${esc((campaign.linking_evidence || []).map((item) => kindText(item.kind)).join(", ") || "the same setup")}</p>
              <p class="factor-impact">${esc(formatTimestamp(campaign.first_seen))} → ${esc(formatTimestamp(campaign.last_seen))}${campaign.brands && campaign.brands.length ? ` · imitates ${esc(campaign.brands.join(", "))}` : ""}</p>
            </button>
          `
        )
        .join("")
    : buildEmptyStateCard(
        "No groups yet",
        "No linked websites found",
        "Groups appear when saved thorough checks share something that is hard to share by accident: the same security certificate, tracking ID, place form data is sent, Telegram bot or redirect destination."
      );

  campaignsPanel.innerHTML = `
    <div class="batch-summary-cards">
      ${metrics.map(([label, value]) => `<div class="batch-summary-card"><p class="fact-label">${esc(label)}</p><p class="batch-summary-value">${esc(Number(value).toLocaleString())}</p></div>`).join("")}
    </div>
    <p class="helper-copy">Sharing a cheap web host means little; sharing the place stolen data is sent means a lot. Each group lists what its websites share. Open one to see why.</p>
    <div class="campaign-list">${cards}</div>
    <div id="campaign-detail"></div>
  `;
  campaignsPanel.querySelectorAll(".campaign-card").forEach((card) => {
    card.addEventListener("click", () => loadCampaignDetail(card.dataset.campaignId));
  });
}

async function loadCampaignDetail(campaignId) {
  const detail = document.getElementById("campaign-detail");
  if (!detail) {
    return;
  }
  detail.innerHTML = buildEmptyStateCard("Campaign", "", "Loading campaign evidence…", true);
  try {
    const [campaignResponse, graphResponse] = await Promise.all([
      fetch(`/api/campaigns/${encodeURIComponent(campaignId)}`),
      fetch(`/api/campaigns/${encodeURIComponent(campaignId)}/graph`),
    ]);
    const campaignData = await campaignResponse.json();
    const graphData = await graphResponse.json();
    if (!campaignResponse.ok) {
      throw new Error(campaignData.error || "Could not load the campaign.");
    }
    renderCampaignDetail(detail, campaignData.campaign, graphData.graph);
    detail.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    detail.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

function renderCampaignDetail(container, campaign, graph) {
  container.innerHTML = `
    <article class="campaign-detail">
      <div class="campaign-detail-head">
        <div>
          <p class="section-kicker">Group ${esc(campaign.id)}</p>
          <h3 class="empty-state-title">${esc(campaign.verdict_label)}</h3>
          <p class="factor-impact">${esc(campaign.size)} websites · ${esc((campaign.links || []).length)} connection${(campaign.links || []).length === 1 ? "" : "s"} between them · first seen ${esc(formatTimestamp(campaign.first_seen))} · ${esc(campaignStatusText(campaign.status))}</p>
        </div>
        <div class="report-links">
          <a class="report-link" href="/reports/campaign/${encodeURIComponent(campaign.id)}" target="_blank" rel="noopener">Printable report</a>
          <a class="report-link" href="/api/reports/campaign/${encodeURIComponent(campaign.id)}?format=md">Report as text (Markdown)</a>
          <a class="report-link needs-analyst" href="/api/stix/campaign/${encodeURIComponent(campaign.id)}" title="STIX 2.1 file that other security tools can import">For security tools (STIX)</a>
        </div>
      </div>
      <section>
        <p class="section-kicker">How urgent: ${esc(campaign.priority ?? 0)} out of 100</p>
        <ul class="evidence-notes">${(campaign.priority_reasons || []).map((item) => `<li>${esc(item.reason)} <span class="muted">(+${esc(item.points)})</span></li>`).join("")}</ul>
      </section>
      <p class="campaign-caveat">${esc(campaign.caveat)}</p>

      <section>
        <p class="section-kicker">Map of connections</p>
        <p class="helper-copy">Circles are websites (red: phishing, amber: be careful, green: looks safe). Diamonds are the things they share. Drag to move them.</p>
        <div class="graph-canvas" id="campaign-graph"></div>
      </section>

      <section>
        <p class="section-kicker">Why these websites are linked</p>
        <div class="link-list">${(campaign.links || []).slice(0, 30).map(buildLinkCard).join("")}</div>
      </section>

      <section>
        <p class="section-kicker">Websites in this group</p>
        <div class="batch-table-wrap">
          <table class="batch-table">
            <thead><tr><th>Website</th><th>Our result</th><th>Reviewed as</th><th>Highest score</th><th>First seen</th><th>Checks</th><th></th></tr></thead>
            <tbody>
              ${(campaign.members || [])
                .map(
                  (member) => `
                    <tr>
                      <td>${esc(member.domain)}</td>
                      <td><span class="risk-pill ${statusClass(member.classification)}">${esc(member.classification ? humanVerdictTitle(member.classification) : "Unknown")}</span></td>
                      <td>${member.analyst_label ? `<span class="risk-pill ${member.analyst_label === "phishing" ? "status-phishing" : "status-safe"}">${member.analyst_label === "phishing" ? "Phishing" : "Safe"}</span>` : "—"}</td>
                      <td>${esc(member.max_risk ?? "—")}</td>
                      <td>${esc(formatTimestamp(member.first_seen))}</td>
                      <td>${esc(member.scan_count ?? 0)}</td>
                      <td><button type="button" class="secondary history-button" data-domain="${esc(member.domain)}">History</button></td>
                    </tr>
                  `
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <p class="section-kicker">What they share</p>
        <div class="fact-grid">
          ${(campaign.shared_values || [])
            .slice(0, 16)
            .map((item) => buildFactItem([`${item.label}${item.commodity ? " (common provider, weak clue)" : ""}`, `${item.value} · ${item.members} websites`]))
            .join("") || '<p class="content-note">Nothing shared.</p>'}
        </div>
      </section>

      <section>
        <p class="section-kicker">What happened when</p>
        ${buildTimeline(campaign.timeline || [])}
      </section>
      <div id="domain-history-detail"></div>
    </article>
  `;
  container.querySelectorAll(".history-button").forEach((button) => {
    button.addEventListener("click", () => loadDomainHistory(button.dataset.domain, "domain-history-detail"));
  });
  renderGraph(document.getElementById("campaign-graph"), graph);
}

function campaignStatusText(status) {
  return { active: "Active lately", dormant: "Quiet lately" }[status] || "Unknown";
}

function buildLinkCard(link) {
  return `
    <div class="link-card">
      <div class="link-card-head">
        <p class="factor-title">${esc(link.a)} ↔ ${esc(link.b)}</p>
        <span class="risk-pill ${link.strength === "strong" ? "status-phishing" : "status-suspicious"}" title="How sure we are these two are connected">${esc(link.strength === "strong" ? "Strong link" : "Possible link")} · ${esc(Math.round(link.score * 100))}%</span>
      </div>
      <ul class="evidence-list">
        ${(link.evidence || [])
          .map(
            (item) => `
              <li class="${item.commodity ? "evidence-weak" : ""}">
                <span class="evidence-weight">${esc(Math.round(item.weight * 100))}%</span>
                <span><strong>${esc(item.label)}</strong> · <code>${esc(item.value)}</code><br><span class="factor-impact">${esc(item.reason)}</span></span>
              </li>
            `
          )
          .join("")}
      </ul>
    </div>
  `;
}

function buildTimeline(events) {
  if (!events.length) {
    return '<p class="content-note">Nothing recorded yet. Checking the websites again over time shows what changes.</p>';
  }
  return `
    <ol class="timeline">
      ${events
        .slice(0, 80)
        .map(
          (event) => `
            <li class="timeline-item timeline-${esc(timelineTone(event.type))}">
              <p class="fact-label">${esc(formatTimestamp(event.at))} · ${esc(eventText(event.type))}</p>
              <p class="factor-impact">${esc(event.description)}</p>
            </li>
          `
        )
        .join("")}
    </ol>
  `;
}

async function loadDomainHistory(domain, targetId = null) {
  const target = targetId ? document.getElementById(targetId) : document.getElementById("domain-lookup-results");
  if (!target) {
    return;
  }
  target.innerHTML = buildEmptyStateCard("History", "", `Loading ${domain}…`, true);
  try {
    const [historyResponse, relatedResponse] = await Promise.all([
      fetch(`/api/domains/${encodeURIComponent(domain)}/history`),
      fetch(`/api/domains/${encodeURIComponent(domain)}/related`),
    ]);
    const history = (await historyResponse.json()).history || {};
    const related = (await relatedResponse.json()).related || [];
    if (!history.found) {
      target.innerHTML = buildEmptyStateCard("History", "Not in saved history", `${domain} has no saved scans yet. Save a live scan to start tracking it.`, true);
      return;
    }
    const values = history.values || {};
    const valueRows = Object.entries(values)
      .filter(([kind]) => !["brand_target"].includes(kind))
      .map(([kind, spans]) => buildFactItem([sentenceCase(kindText(kind)), spans.map((span) => `${span.value} (${formatShortDate(span.first_seen)}–${formatShortDate(span.last_seen)})`).slice(0, 4).join(", ")]))
      .join("");
    target.innerHTML = `
      <article class="campaign-detail">
        <p class="section-kicker">Domain history</p>
        <h3 class="empty-state-title">${esc(history.domain)}</h3>
        <div class="report-links">
          <a class="report-link" href="/reports/domain/${encodeURIComponent(history.domain)}" target="_blank" rel="noopener">Investigation report</a>
          <a class="report-link" href="/api/reports/domain/${encodeURIComponent(history.domain)}?format=md">Markdown</a>
          <a class="report-link needs-analyst" href="/api/stix/domain/${encodeURIComponent(history.domain)}" title="STIX 2.1 file that other security tools can import">For security tools (STIX)</a>
        </div>
        <p class="factor-impact">${esc(history.scan_count)} saved scans (${esc(history.live_scan_count)} live) · first seen ${esc(formatTimestamp(history.first_seen))} · latest verdict ${esc(history.latest_classification)}${history.campaign_id ? ` · part of ${esc(history.campaign_id)}` : ""}</p>
        <section><p class="section-kicker">Observed infrastructure</p><div class="fact-grid">${valueRows || '<p class="content-note">No live infrastructure recorded yet.</p>'}</div></section>
        <section><p class="section-kicker">Changes over time</p>${buildTimeline(history.events || [])}</section>
        <section><p class="section-kicker">Related domains</p><div class="link-list">${related.length ? related.map((item) => buildLinkCard({ ...item, a: history.domain, b: item.domain })).join("") : '<p class="content-note">No linked domains in saved history.</p>'}</div></section>
      </article>
    `;
  } catch (error) {
    target.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

// Shown inside the single-link result (called from app.js).
function buildRelationshipSection(relationships) {
  if (!relationships || !relationships.domain) {
    return '<p class="content-note">Relationship checks were not available for this link.</p>';
  }
  const related = relationships.related || [];
  if (!related.length) {
    return `<p class="content-note">No saved domain shares meaningful infrastructure with ${esc(relationships.domain)}${relationships.weak_overlaps ? ` (${esc(relationships.weak_overlaps)} weak overlap(s), such as shared hosting, were ignored)` : ""}. Relationships use live evidence from saved scans.</p>`;
  }
  const campaigns = (relationships.campaigns || [])
    .map((campaign) => `<span class="risk-pill ${campaignToneClass(campaign.verdict)}">${esc(campaignVerdictShort(campaign.verdict))} · ${esc(campaign.size)} domains</span>`)
    .join(" ");
  return `
    ${campaigns ? `<p class="factor-impact">Connected to: ${campaigns}</p>` : ""}
    <div class="link-list">${related.map((item) => buildLinkCard({ ...item, a: relationships.domain, b: item.domain })).join("")}</div>
    <p class="campaign-caveat">${esc(relationships.caveat)}</p>
  `;
}

function campaignVerdictShort(verdict) {
  return { confirmed_phishing_campaign: "Confirmed phishing", phishing_campaign: "Phishing campaign", suspicious_cluster: "Suspicious cluster", related_infrastructure: "Related infrastructure" }[verdict] || "Related";
}

function campaignToneClass(verdict) {
  return verdict === "phishing_campaign" || verdict === "confirmed_phishing_campaign" ? "status-phishing" : verdict === "suspicious_cluster" ? "status-suspicious" : "status-safe";
}

function timelineTone(type) {
  if (["verdict_changed", "new_target_brand", "page_online"].includes(type)) {
    return "alert";
  }
  if (["first_seen", "campaign_started", "domain_joined"].includes(type)) {
    return "start";
  }
  return "change";
}

// ---- Force-directed SVG graph (no external libraries) ----
function renderGraph(container, graph) {
  if (!container) {
    return;
  }
  container.replaceChildren();
  const nodes = (graph && graph.nodes) || [];
  const edges = (graph && graph.edges) || [];
  if (!nodes.length) {
    container.textContent = "No graph data.";
    return;
  }
  const width = container.clientWidth || 800;
  const height = Math.max(360, Math.min(620, 140 + nodes.length * 14));
  const index = new Map(nodes.map((node, i) => [node.id, i]));
  const positions = nodes.map((_node, i) => {
    const angle = (2 * Math.PI * i) / nodes.length;
    return { x: width / 2 + Math.cos(angle) * width * 0.3, y: height / 2 + Math.sin(angle) * height * 0.3, vx: 0, vy: 0 };
  });
  const links = edges.filter((edge) => index.has(edge.source) && index.has(edge.target)).map((edge) => ({ ...edge, s: index.get(edge.source), t: index.get(edge.target) }));

  for (let step = 0; step < 300; step += 1) {
    const cooling = 1 - step / 300;
    for (let i = 0; i < nodes.length; i += 1) {
      for (let j = i + 1; j < nodes.length; j += 1) {
        const dx = positions[i].x - positions[j].x;
        const dy = positions[i].y - positions[j].y;
        const distanceSq = Math.max(dx * dx + dy * dy, 25);
        const force = 12000 / distanceSq;
        const distance = Math.sqrt(distanceSq);
        positions[i].vx += (dx / distance) * force;
        positions[i].vy += (dy / distance) * force;
        positions[j].vx -= (dx / distance) * force;
        positions[j].vy -= (dy / distance) * force;
      }
    }
    links.forEach((link) => {
      const a = positions[link.s];
      const b = positions[link.t];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const distance = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
      const force = (distance - 150) * 0.03;
      a.vx += (dx / distance) * force;
      a.vy += (dy / distance) * force;
      b.vx -= (dx / distance) * force;
      b.vy -= (dy / distance) * force;
    });
    positions.forEach((p) => {
      p.vx += (width / 2 - p.x) * 0.001;
      p.vy += (height / 2 - p.y) * 0.003;
      p.x = Math.min(width - 30, Math.max(30, p.x + p.vx * cooling));
      p.y = Math.min(height - 20, Math.max(20, p.y + p.vy * cooling));
      p.vx *= 0.6;
      p.vy *= 0.6;
    });
  }

  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("class", "graph-svg");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Relationship graph of domains and shared evidence");
  const lineElements = links.map((link) => {
    const line = document.createElementNS(SVG_NS, "line");
    line.setAttribute("class", "graph-edge");
    line.setAttribute("stroke", EVIDENCE_COLORS[link.kind] || "#94a3b8");
    line.setAttribute("stroke-width", String(1 + link.weight * 3));
    svg.appendChild(line);
    return line;
  });
  const nodeElements = nodes.map((node, i) => {
    const group = document.createElementNS(SVG_NS, "g");
    group.setAttribute("class", `graph-node graph-${node.type}`);
    const title = document.createElementNS(SVG_NS, "title");
    title.textContent = node.type === "domain" ? `${node.label} · ${node.classification || "unknown"} · max risk ${node.max_risk ?? "?"}` : `${node.label} (weight ${node.weight})`;
    group.appendChild(title);
    let shape;
    if (node.type === "domain") {
      shape = document.createElementNS(SVG_NS, "circle");
      shape.setAttribute("r", node.focus ? "13" : "10");
      shape.setAttribute("class", `graph-domain-shape graph-${node.classification || "unknown"}`);
    } else {
      shape = document.createElementNS(SVG_NS, "rect");
      shape.setAttribute("width", "12");
      shape.setAttribute("height", "12");
      shape.setAttribute("x", "-6");
      shape.setAttribute("y", "-6");
      shape.setAttribute("transform", "rotate(45)");
      shape.setAttribute("fill", EVIDENCE_COLORS[node.kind] || "#94a3b8");
    }
    group.appendChild(shape);
    const text = document.createElementNS(SVG_NS, "text");
    text.setAttribute("class", "graph-label");
    text.setAttribute("x", "14");
    text.setAttribute("y", "4");
    const label = node.type === "domain" ? node.label : kindText(node.kind || node.label);
    text.textContent = label.length > 32 ? `${label.slice(0, 31)}…` : label;
    group.appendChild(text);
    enableDrag(group, svg, positions[i], update);
    svg.appendChild(group);
    return group;
  });

  function update() {
    links.forEach((link, i) => {
      lineElements[i].setAttribute("x1", positions[link.s].x);
      lineElements[i].setAttribute("y1", positions[link.s].y);
      lineElements[i].setAttribute("x2", positions[link.t].x);
      lineElements[i].setAttribute("y2", positions[link.t].y);
    });
    nodeElements.forEach((element, i) => element.setAttribute("transform", `translate(${positions[i].x}, ${positions[i].y})`));
  }
  update();
  container.appendChild(svg);

  const legend = document.createElement("div");
  legend.className = "graph-legend";
  const kinds = [...new Set(links.map((link) => link.kind))];
  kinds.forEach((kind) => {
    const item = document.createElement("span");
    item.className = "graph-legend-item";
    const swatch = document.createElement("span");
    swatch.className = "graph-legend-swatch";
    swatch.style.background = EVIDENCE_COLORS[kind] || "#94a3b8";
    item.appendChild(swatch);
    item.appendChild(document.createTextNode(kindText(kind)));
    legend.appendChild(item);
  });
  container.appendChild(legend);
}

function enableDrag(element, svg, position, onMove) {
  element.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    element.setPointerCapture(event.pointerId);
    const move = (moveEvent) => {
      const point = svg.createSVGPoint();
      point.x = moveEvent.clientX;
      point.y = moveEvent.clientY;
      const local = point.matrixTransform(svg.getScreenCTM().inverse());
      position.x = local.x;
      position.y = local.y;
      onMove();
    };
    const stop = () => {
      element.removeEventListener("pointermove", move);
      element.removeEventListener("pointerup", stop);
    };
    element.addEventListener("pointermove", move);
    element.addEventListener("pointerup", stop);
  });
}


// ---- Analyst feedback (batch 5) ----
const feedbackPanel = document.getElementById("feedback-results");
const feedbackTab = document.querySelector('[data-panel-target="feedback-panel"]');
if (feedbackTab) {
  feedbackTab.addEventListener("click", () => loadFeedback());
}

// Shown under the single-link result (called from app.js).
function buildAnalystSection(data) {
  const engine = data.risk_engine || {};
  const domain = (data.extracted_features && data.extracted_features.registered_domain) || "";
  const reportLinks = data.saved_to_history && domain
    ? `<p class="plain-footnote"><a href="/reports/domain/${encodeURIComponent(domain)}" target="_blank" rel="noopener">Open a printable report for ${esc(domain)}</a></p>`
    : "";
  return `
    <section class="plain-section analyst-card needs-analyst" data-feedback-url="${esc(data.url)}" data-engine-classification="${esc((engine.automatic && engine.automatic.classification) || data.classification)}" data-engine-probability="${esc(engine.probability ?? "")}">
      <h4>Do you know better?</h4>
      <p>If you know this link is phishing or safe, tell us. Your answer replaces ours the next time this link is checked, and helps improve the checker.</p>
      <div class="analyst-form">
        <button type="button" class="secondary analyst-button" data-label="phishing">It's phishing</button>
        <button type="button" class="secondary analyst-button" data-label="legitimate">It's safe</button>
        <select class="analyst-scope" aria-label="Apply my answer to">
          <option value="url">Just this link</option>
          <option value="domain">The whole website${domain ? ` (${esc(domain)})` : ""}</option>
        </select>
        <input class="analyst-note" type="text" maxlength="1000" placeholder="Why? (optional)" aria-label="Why? (optional)">
      </div>
      <p class="form-message muted analyst-message"></p>
      ${reportLinks}
    </section>
  `;
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest(".analyst-button");
  if (!button) {
    return;
  }
  const card = button.closest(".analyst-card");
  const message = card.querySelector(".analyst-message");
  button.disabled = true;
  try {
    const response = await fetch("/api/feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: card.dataset.feedbackUrl,
        label: button.dataset.label,
        scope: card.querySelector(".analyst-scope").value,
        note: card.querySelector(".analyst-note").value,
        engine_classification: card.dataset.engineClassification,
        engine_probability: card.dataset.engineProbability ? Number(card.dataset.engineProbability) : null,
      }),
    });
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "Could not save the decision.");
    }
    message.textContent = `Thanks, saved. The next check of this ${payload.feedback.scope === "domain" ? "website" : "link"} will show your answer.`;
    message.className = "form-message success analyst-message";
  } catch (error) {
    message.textContent = error.message;
    message.className = "form-message error analyst-message";
  } finally {
    button.disabled = false;
  }
});

async function loadFeedback() {
  if (!feedbackPanel) {
    return;
  }
  feedbackPanel.innerHTML = buildEmptyStateCard("Feedback", "", "Loading analyst decisions…", true);
  try {
    const response = await fetch("/api/feedback?limit=200");
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "Could not load feedback.");
    }
    renderFeedback(data.feedback || [], data.summary || {}, data.learning || {});
  } catch (error) {
    feedbackPanel.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

function buildLearningNote(learning) {
  if (!learning.active) {
    return '<p class="plain-footnote">The checker isn\'t learning from these answers yet. Once there are enough (at least 30, with 10 of each kind), an administrator can run <code>scripts/learn_expert_weights.py</code>; the new settings are only used if they predict answers better than the current ones.</p>';
  }
  const changes = Object.entries(learning.changes || {});
  return `<p class="plain-footnote">The checker has learned from <strong>${esc(learning.examples)}</strong> answers (updated ${esc(formatTimestamp(learning.created_at))}).${
    changes.length ? ` It now gives different weight to: ${esc(changes.map(([rule]) => rule.replace(/_/g, " ")).join(", "))}.` : ""
  }</p>`;
}

function renderFeedback(items, summary, learning = {}) {
  if (!items.length) {
    feedbackPanel.innerHTML = `<p class="empty-hint">No answers yet. After checking a link, use “It's phishing” or “It's safe” under the result.</p>${buildLearningNote(learning)}`;
    return;
  }
  const metrics = [
    ["Answers", summary.total || 0],
    ["Checker was right", summary.engine_confirmed || 0],
    ["Checker warned about a safe link", summary.false_positives || 0],
    ["Checker missed phishing", summary.false_negatives || 0],
  ];
  const agreement = summary.agreement_rate === null || summary.agreement_rate === undefined ? "n/a" : `${Math.round(summary.agreement_rate * 1000) / 10}%`;
  feedbackPanel.innerHTML = `
    <div class="batch-summary-cards">
      ${metrics.map(([label, value]) => `<div class="batch-summary-card"><p class="fact-label">${esc(label)}</p><p class="batch-summary-value">${esc(Number(value).toLocaleString())}</p></div>`).join("")}
    </div>
    <p class="helper-copy">The checker agreed with people <strong>${esc(agreement)}</strong> of the time. This only counts links someone chose to review, so it isn't a full accuracy figure.</p>
    ${buildLearningNote(learning)}
    <p class="plain-footnote needs-analyst"><a href="/api/feedback/export.csv">Download answers as a CSV file</a> (single-link answers only, for retraining the checker).</p>
    ${
      items.length
        ? `<div class="batch-table-wrap"><table class="batch-table">
            <thead><tr><th>When</th><th>Link or website</th><th>Answer</th><th>Checker said</th><th>Note</th><th></th></tr></thead>
            <tbody>${items
              .map(
                (item) => `<tr>
                  <td>${esc(formatTimestamp(item.created_at))}</td>
                  <td>${esc(item.scope === "domain" ? `${item.domain} (whole website)` : item.url)}</td>
                  <td><span class="risk-pill ${item.label === "phishing" ? "status-phishing" : "status-safe"}">${item.label === "phishing" ? "Phishing" : "Safe"}</span></td>
                  <td>${esc(item.engine_classification ? humanVerdictTitle(item.engine_classification) : "Unknown")}</td>
                  <td>${esc(item.note || "")}</td>
                  <td><button type="button" class="secondary retract-button needs-analyst" data-feedback-id="${esc(item.id)}">Undo</button></td>
                </tr>`
              )
              .join("")}</tbody></table></div>`
        : buildEmptyStateCard("No decisions yet", "Nothing reviewed", "Use “Confirm phishing” or “Mark legitimate” under any link result to record a decision.")
    }
  `;
  feedbackPanel.querySelectorAll(".retract-button").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      await fetch(`/api/feedback/${encodeURIComponent(button.dataset.feedbackId)}/retract`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      loadFeedback();
    });
  });
}

const form = document.getElementById("analyze-form");
const urlInput = document.getElementById("url-input");
const result = document.getElementById("result");
const formMessage = document.getElementById("form-message");
const analyzeButton = document.getElementById("analyze-button");
const batchFileInput = document.getElementById("batch-file");
const batchAnalyzeButton = document.getElementById("batch-analyze-button");
const batchSampleButton = document.getElementById("batch-sample-button");
const batchMessage = document.getElementById("batch-message");
const batchResults = document.getElementById("batch-results");
const modelReportPanel = document.getElementById("model-report-panel");
const threatLensPanel = document.getElementById("threatlens-results");
const themeToggle = document.getElementById("theme-toggle");
const themeToggleIcon = document.getElementById("theme-toggle-icon");
const clearUrlButton = document.getElementById("clear-url");
const workspaceTabs = Array.from(document.querySelectorAll(".workspace-tab"));
const workspacePanels = Array.from(document.querySelectorAll(".workspace-panel"));
const THEME_STORAGE_KEY = "nexus-sentinel-theme";
let currentBatchData = null;
let currentSingleResult = null;
let batchFilterValue = "all";
const BATCH_PAGE = 50;
const JOB_STATUS_TEXT = { queued: "waiting", running: "checking now", cancelling: "stopping", completed: "finished", cancelled: "stopped", failed: "failed" };  // rows drawn at a time; long lists stay quick on phones
let batchShownCount = BATCH_PAGE;
let batchSortValue = "score_desc";
let currentThreatLensRange = "all";
const ACTIVE_JOB_KEY = "nexus-sentinel-active-job";
const JOB_PAGE_SIZE = 500;
const batchSaveInput = document.getElementById("batch-save-history");
const batchJobsList = document.getElementById("batch-jobs");
let currentJob = null;
let jobPollTimer = null;

applyTheme(loadThemePreference());

// Escape any server- or page-derived text before it is placed in innerHTML.
// Phishing pages control their titles, URLs and redirect targets, so they
// must never be rendered as markup.
function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
loadModelReport();
loadThreatLens();
loadRecentJobs();
resumeActiveJob();

themeToggle.addEventListener("click", () => {
  const nextTheme = document.body.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(nextTheme);
  window.localStorage.setItem(THEME_STORAGE_KEY, nextTheme);
});

workspaceTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    setActivePanel(tab.dataset.panelTarget || "url-panel");
  });
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const preparedUrl = prepareUrl(urlInput.value);
  if (!preparedUrl.ok) {
    formMessage.textContent = preparedUrl.message;
    formMessage.className = "form-message error";
    return;
  }

  urlInput.value = preparedUrl.url;
  formMessage.textContent = "";
  formMessage.className = "form-message muted";
  result.innerHTML = '<p class="empty-hint">Checking this link. Opening the page can take a few seconds…</p>';
  setAnalyzeButtonState(true);

  try {
    const response = await fetch(
      `/api/analyze?url=${encodeURIComponent(preparedUrl.url)}`
    );
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Analysis failed.");
    }

    renderResult(data);
    loadThreatLens();
    formMessage.textContent = "";
    formMessage.className = "form-message success";
  } catch (error) {
    formMessage.textContent = error.message;
    formMessage.className = "form-message error";
    result.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  } finally {
    setAnalyzeButtonState(false);
  }
});

document.querySelectorAll("[data-sample-url]").forEach((button) => {
  button.addEventListener("click", () => {
    urlInput.value = button.dataset.sampleUrl || "";
    formMessage.textContent = "Example URL loaded.";
    formMessage.className = "form-message muted";
    urlInput.focus();
  });
});

clearUrlButton.addEventListener("click", () => {
  urlInput.value = "";
  formMessage.textContent = "URL field cleared.";
  formMessage.className = "form-message muted";
  urlInput.focus();
});

batchFileInput.addEventListener("change", () => {
  if (!batchFileInput.files || !batchFileInput.files.length) {
    batchMessage.textContent = "Choose a CSV file to analyze.";
    batchMessage.className = "form-message muted";
    return;
  }

  batchMessage.textContent = `${batchFileInput.files[0].name} ready for analysis.`;
  batchMessage.className = "form-message muted";
});

batchAnalyzeButton.addEventListener("click", async () => {
  const file = batchFileInput.files && batchFileInput.files[0];
  if (!file) {
    batchMessage.textContent = "Choose a CSV file with URLs first.";
    batchMessage.className = "form-message error";
    return;
  }

  const modeInput = document.querySelector('input[name="batch-mode"]:checked');
  const mode = modeInput ? modeInput.value : "quick";
  setBatchButtonState(true);
  batchMessage.textContent = "Uploading the file and creating a background job.";
  batchMessage.className = "form-message muted";

  try {
    const csvText = await file.text();
    const response = await fetch("/api/jobs", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        csv_text: csvText,
        mode,
        private: !(batchSaveInput && batchSaveInput.checked),
        source_name: file.name,
      }),
    });
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "The batch job could not be created.");
    }

    const duplicates = data.job.duplicates_removed || 0;
    batchMessage.textContent = `Job started for ${data.job.total.toLocaleString()} unique links${duplicates ? ` (${duplicates.toLocaleString()} duplicates removed)` : ""}. You can leave this page and come back.`;
    batchMessage.className = "form-message muted";
    startTrackingJob(data.job);
  } catch (error) {
    batchMessage.textContent = error.message;
    batchMessage.className = "form-message error";
    setBatchButtonState(false);
  }
});

function startTrackingJob(job) {
  currentJob = job;
  batchFilterValue = "all";
  batchShownCount = BATCH_PAGE;
  batchSortValue = "score_desc";
  window.localStorage.setItem(ACTIVE_JOB_KEY, job.id);
  setBatchButtonState(true);
  renderJobProgress(job);
  scheduleJobPoll();
}

function scheduleJobPoll() {
  window.clearTimeout(jobPollTimer);
  jobPollTimer = window.setTimeout(pollJob, 1200);
}

async function pollJob() {
  if (!currentJob) {
    return;
  }
  try {
    const response = await fetch(`/api/jobs/${encodeURIComponent(currentJob.id)}`);
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "Could not read job progress.");
    }
    currentJob = data.job;
    if (["queued", "running", "cancelling"].includes(currentJob.status)) {
      renderJobProgress(currentJob);
      scheduleJobPoll();
      return;
    }
    await finishJob(currentJob);
  } catch (error) {
    batchMessage.textContent = `${error.message} Retrying…`;
    batchMessage.className = "form-message error";
    jobPollTimer = window.setTimeout(pollJob, 4000);
  }
}

async function finishJob(job) {
  window.localStorage.removeItem(ACTIVE_JOB_KEY);
  setBatchButtonState(false);
  const statusCopy = {
    completed: "Batch complete.",
    cancelled: "Batch cancelled. Results processed before cancelling are kept.",
    failed: `Batch failed: ${job.error || "unknown error"}.`,
  }[job.status] || "Batch finished.";
  batchMessage.textContent = `${statusCopy} ${job.completed.toLocaleString()} analyzed${job.failed ? `, ${job.failed.toLocaleString()} could not be analyzed` : ""}.`;
  batchMessage.className = job.status === "completed" ? "form-message success" : "form-message muted";
  if (job.processed > 0) {
    await loadJobResults();
  } else {
    batchResults.innerHTML = buildEmptyStateCard("Batch", "No results", "The job finished before any links were analyzed.");
  }
  if (job.save_to_history) {
    loadThreatLens();
  }
  loadRecentJobs();
}

async function loadJobResults() {
  if (!currentJob) {
    return;
  }
  const params = new URLSearchParams({
    limit: String(JOB_PAGE_SIZE),
    sort: batchSortValue,
  });
  if (batchFilterValue !== "all") {
    params.set("classification", batchFilterValue);
  }
  const response = await fetch(`/api/jobs/${encodeURIComponent(currentJob.id)}/results?${params}`);
  const data = await response.json();
  if (!response.ok) {
    batchResults.innerHTML = `<p class="error">${esc(data.error || "Could not load results.")}</p>`;
    return;
  }
  currentBatchData = {
    jobId: currentJob.id,
    job: currentJob,
    summary: currentJob.summary || {},
    results: Array.isArray(data.results) ? data.results : [],
    totalMatching: data.total_matching || 0,
  };
  renderBatchWorkspace();
}

function renderJobProgress(job) {
  const pct = Math.max(0, Math.min(100, Number(job.progress_pct || 0)));
  const eta = job.eta_seconds != null ? formatDuration(job.eta_seconds) : "estimating…";
  const rate = job.rate_per_second != null ? `${job.rate_per_second} links/s` : "starting…";
  const summary = job.summary || {};
  batchResults.innerHTML = `
    <article class="job-progress-card">
      <div class="job-progress-head">
        <div>
          <p class="section-kicker">Background job · ${esc(job.mode === "live" ? "Live checks" : "Quick scan")}</p>
          <h3 class="empty-state-title">${esc(job.source_name || "Uploaded CSV")}</h3>
          <p class="factor-impact">${esc(sentenceCase(job.status))} · ${job.processed.toLocaleString()} of ${job.total.toLocaleString()} processed · ${esc(rate)} · ETA ${esc(eta)}</p>
        </div>
        <button id="job-cancel-button" type="button" class="secondary" ${job.status === "cancelling" ? "disabled" : ""}>
          ${job.status === "cancelling" ? "Cancelling…" : "Cancel job"}
        </button>
      </div>
      <div class="job-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}">
        <div class="job-progress-fill" style="width: ${pct}%"></div>
      </div>
      <div class="meta-strip">
        <span class="meta-pill">${pct.toFixed(1)}%</span>
        <span class="meta-pill">${(summary.phishing || 0).toLocaleString()} phishing</span>
        <span class="meta-pill">${(summary.suspicious || 0).toLocaleString()} suspicious</span>
        <span class="meta-pill">${(summary.safe || 0).toLocaleString()} safe</span>
        <span class="meta-pill">${(job.failed || 0).toLocaleString()} failed</span>
      </div>
    </article>
  `;
  const cancelButton = document.getElementById("job-cancel-button");
  if (cancelButton) {
    cancelButton.addEventListener("click", cancelCurrentJob);
  }
}

async function cancelCurrentJob() {
  if (!currentJob) {
    return;
  }
  const response = await fetch(`/api/jobs/${encodeURIComponent(currentJob.id)}/cancel`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  const data = await response.json();
  if (response.ok && data.job) {
    currentJob = data.job;
    renderJobProgress(currentJob);
    scheduleJobPoll();
  }
}

async function resumeActiveJob() {
  const jobId = window.localStorage.getItem(ACTIVE_JOB_KEY);
  if (jobId) {
    await openJob(jobId);
  }
}

async function openJob(jobId) {
  try {
    const response = await fetch(`/api/jobs/${encodeURIComponent(jobId)}`);
    const data = await response.json();
    if (!response.ok) {
      window.localStorage.removeItem(ACTIVE_JOB_KEY);
      return;
    }
    currentJob = data.job;
    if (["queued", "running", "cancelling"].includes(currentJob.status)) {
      startTrackingJob(currentJob);
    } else {
      await loadJobResults();
    }
  } catch (_error) {
    window.localStorage.removeItem(ACTIVE_JOB_KEY);
  }
}

async function loadRecentJobs() {
  if (!batchJobsList) {
    return;
  }
  try {
    const response = await fetch("/api/jobs");
    const data = await response.json();
    if (!response.ok) {
      return;
    }
    const limits = data.limits || {};
    const limitCopy = document.getElementById("batch-limit-copy");
    if (limitCopy && limits.quick_max_urls) {
      const recommended = limits.recommended_urls ? ` Recommended: about ${Number(limits.recommended_urls).toLocaleString()} links per batch.` : "";
      limitCopy.textContent = `Up to ${Number(limits.quick_max_urls).toLocaleString()} links with Quick, or ${Number(limits.live_max_urls).toLocaleString()} with Thorough.${recommended} Repeated links are checked once.`;
    }
    const jobs = Array.isArray(data.jobs) ? data.jobs : [];
    if (!jobs.length) {
      batchJobsList.innerHTML = "";
      return;
    }
    batchJobsList.innerHTML = `
      <p class="section-kicker">Recent lists</p>
      <div class="job-list">
        ${jobs
          .slice(0, 8)
          .map(
            (job) => `
              <div class="job-list-row">
                <div>
                  <p class="factor-title">${esc(job.source_name || job.id)}</p>
                  <p class="factor-impact">${esc(formatTimestamp(job.created_at))} · ${esc(job.mode === "live" ? "Thorough" : "Quick")} · ${job.processed.toLocaleString()} of ${job.total.toLocaleString()} links · ${esc(JOB_STATUS_TEXT[job.status] || job.status)}</p>
                </div>
                <button type="button" class="secondary job-open-button" data-job-id="${esc(job.id)}">Open</button>
              </div>
            `
          )
          .join("")}
      </div>
    `;
    batchJobsList.querySelectorAll(".job-open-button").forEach((button) => {
      button.addEventListener("click", () => {
        batchFilterValue = "all";
        batchShownCount = BATCH_PAGE;
        openJob(button.dataset.jobId);
      });
    });
  } catch (_error) {
    // Recent jobs are a convenience; ignore failures.
  }
}

function formatDuration(totalSeconds) {
  const seconds = Math.max(0, Math.round(Number(totalSeconds) || 0));
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return `${minutes}m ${seconds % 60}s`;
  }
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

batchSampleButton.addEventListener("click", () => {
  const sampleCsv = [
    "url",
    "https://example.com",
    "http://192.168.1.5/login",
    "https://pay-update-secure-login.top/a/b/c/d/%2Freset?next=home",
  ].join("\n");
  const sampleBlob = new Blob([sampleCsv], { type: "text/csv" });
  const sampleFile = new File([sampleBlob], "nexus-sentinel-sample.csv", {
    type: "text/csv",
  });
  const transfer = new DataTransfer();
  transfer.items.add(sampleFile);
  batchFileInput.files = transfer.files;
  batchMessage.textContent = "Sample CSV loaded. You can analyze it right away.";
  batchMessage.className = "form-message muted";
});

function setActivePanel(panelId) {
  workspaceTabs.forEach((tab) => {
    const isActive = tab.dataset.panelTarget === panelId;
    tab.classList.toggle("is-active", isActive);
  });

  workspacePanels.forEach((panel) => {
    const isActive = panel.id === panelId;
    panel.classList.toggle("is-active", isActive);
    panel.hidden = !isActive;
  });
}

function renderResult(data) {
  currentSingleResult = data;
  const scoreBreakdown = Array.isArray(data.score_breakdown) ? data.score_breakdown : [];
  const features = data.extracted_features || {};
  const contentAnalysis = data.content_analysis || {};
  const redirectAnalysis = data.redirect_analysis || {};
  const mlAnalysis = data.ml_analysis || {};
  const verdictTone = verdictToneClass(data.classification);
  const plainSummary = buildPlainSummary(data.classification, contentAnalysis, redirectAnalysis);
  const pageChecked = contentAnalysis.status === "fetched";

  result.innerHTML = `
    <div class="verdict ${verdictTone}">
      <div class="verdict-main">
        <h3 class="verdict-title">${humanVerdictTitle(data.classification)}</h3>
        <p class="verdict-advice">${plainSummary}</p>
        <p class="verdict-meta"><span class="verdict-url">${esc(data.url)}</span><br>Checked ${formatTimestamp(data.analyzed_at)} · ${pageChecked ? "we also opened the page" : "we looked at the address only"}</p>
      </div>
      <div class="verdict-score">
        <p class="verdict-score-value">${esc(data.risk_score)}<span>/100</span></p>
        <p class="verdict-score-label">risk score</p>
      </div>
      ${buildScoreScale(data.risk_score)}
    </div>

    ${buildScoreExplanation(data.risk_engine, scoreBreakdown)}

    <section class="plain-section">
      <h4>What you should do</h4>
      <ul class="plain-list">${buildTips(data, features)}</ul>
    </section>

    ${typeof buildAnalystSection === "function" ? buildAnalystSection(data) : ""}

    <details class="tech-details">
      <summary>Technical details <span>for security teams</span></summary>
      <div class="tech-details-body">
        ${buildRiskEngineSection(data.risk_engine)}

        <div class="result-grid result-grid-secondary">
          <section class="result-card">
            <p class="section-kicker">Basic checks passed</p>
            <div class="factor-list">${buildGoodSignalRows(features)}</div>
          </section>
          <section class="result-card">
            <p class="section-kicker">Rule findings</p>
            <div class="factor-list">${buildRiskRows(scoreBreakdown)}</div>
          </section>
        </div>

        <details class="advanced-details">
          <summary>The page</summary>
          <div class="advanced-section-content">
            <p class="content-note">${esc(contentAnalysis.notes || "No page details available.")}</p>
            <div class="fact-grid">${buildContentRows(contentAnalysis)}</div>
          </div>
        </details>

        <details class="advanced-details">
          <summary>Where the link leads (redirects)</summary>
          <div class="advanced-section-content">
            <p class="content-note">${esc(redirectAnalysis.notes || "No redirect details available.")}</p>
            <div class="fact-grid">${buildRedirectRows(redirectAnalysis)}</div>
          </div>
        </details>

        <details class="advanced-details">
          <summary>Forms, scripts and trackers on the page</summary>
          <div class="advanced-section-content">${buildWebsiteIntelSection(contentAnalysis)}</div>
        </details>

        <details class="advanced-details">
          <summary>Hosting, certificate and domain age</summary>
          <div class="advanced-section-content">${buildInfrastructureSection(data.infrastructure || {})}</div>
        </details>

        <details class="advanced-details">
          <summary>Related sites</summary>
          <div class="advanced-section-content">
            ${typeof buildRelationshipSection === "function" ? buildRelationshipSection(data.relationships) : ""}
          </div>
        </details>

        <details class="advanced-details">
          <summary>Link details and model output</summary>
          <div class="advanced-section-content">
            <div class="fact-grid">${buildFactRows(features)}</div>
            <div class="ml-summary">${buildMlSummary(mlAnalysis, data.classification, data.risk_score)}</div>
          </div>
        </details>

        <div class="result-actions">
          <button id="download-single-report" type="button" class="secondary">Download full result (JSON)</button>
        </div>
      </div>
    </details>
  `;

  const downloadButton = document.getElementById("download-single-report");
  if (downloadButton) {
    downloadButton.addEventListener("click", downloadSingleResult);
  }
}

// Safe / caution / danger scale with a marker at the score.
function buildScoreScale(score) {
  const value = Math.max(0, Math.min(Number(score) || 0, 100));
  return `
    <div class="score-scale" aria-hidden="true">
      <div class="score-scale-bar">
        <span class="zone zone-safe"></span><span class="zone zone-caution"></span><span class="zone zone-danger"></span>
        <span class="score-marker" style="left:${value}%"></span>
      </div>
      <div class="score-scale-labels"><span>Safe<b> · 0–34</b></span><span>Be careful<b> · 35–69</b></span><span>Phishing<b> · 70–100</b></span></div>
    </div>
  `;
}

const PLAIN_GROUP_NAMES = {
  url_model: "The web address",
  impersonation: "Pretending to be a known brand",
  link_format: "How the link is written",
  content: "What is on the page",
  redirect: "Where the link sends you",
  infrastructure: "The website's age and setup",
  reputation: "How well known the site is",
  relationships: "Connections to known phishing sites",
  threat_intel: "Public phishing lists",
};

function clueStrength(value, scale) {
  const size = Math.abs(Number(value) || 0) / scale;
  if (size >= 1.2) return { level: 3, word: "strong" };
  if (size >= 0.4) return { level: 2, word: "moderate" };
  return { level: 1, word: "slight" };
}

function buildClueRow(clue) {
  const bars = [1, 2, 3].map((n) => `<i class="${n <= clue.strength.level ? "on" : ""}"></i>`).join("");
  return `
    <li class="clue ${clue.direction}">
      <span class="clue-strength" title="${esc(clue.strength.word)} effect">${bars}</span>
      <div>
        <p class="clue-title">${esc(clue.title)}</p>
        ${clue.detail ? `<p class="clue-detail">${esc(clue.detail)}</p>` : ""}
      </div>
      <span class="clue-word">${esc(clue.strength.word)}</span>
    </li>
  `;
}

// Plain-language "How we got this score": every clue that moved the score,
// largest first, without log-odds or model jargon.
function buildScoreExplanation(engine, scoreBreakdown) {
  const raised = [];
  const lowered = [];
  if (engine && engine.engine === "fused") {
    for (const component of engine.components || []) {
      const group = PLAIN_GROUP_NAMES[component.group] || component.label;
      const items = component.items || [];
      if (component.group === "url_model") {
        // Model contributions: only the parts pushing the same way as the total make sense in words.
        const total = Number(component.log_odds) || 0;
        if (total >= 0.2) {
          const top = items.filter((item) => Number(item.log_odds) > 0).slice(0, 3);
          raised.push({
            title: "The web address has patterns common in phishing links",
            detail: top.map((item) => item.label).join(", "),
            value: total,
            direction: "raises",
          });
        } else if (total <= -0.2) {
          lowered.push({ title: "The web address looks like a normal website address", detail: "", value: total, direction: "lowers" });
        }
        continue;
      }
      for (const item of items) {
        const value = Number(item.log_odds) || 0;
        if (Math.abs(value) < 0.05) continue;
        const clue = { title: item.label, detail: item.reason || group, value, direction: value > 0 ? "raises" : "lowers" };
        (value > 0 ? raised : lowered).push(clue);
      }
    }
    raised.sort((a, b) => b.value - a.value);
    lowered.sort((a, b) => a.value - b.value);
    const scale = 1;
    raised.forEach((clue) => (clue.strength = clueStrength(clue.value, scale)));
    lowered.forEach((clue) => (clue.strength = clueStrength(clue.value, scale)));
  } else {
    for (const item of scoreBreakdown) {
      const points = Number(item.points) || 0;
      raised.push({ title: item.title || item.reason, detail: item.reason, value: points, direction: "raises", strength: clueStrength(points, 10) });
    }
  }

  const floors = (engine && engine.floors_applied) || [];
  const analyst = engine && engine.analyst;
  return `
    <section class="plain-section explain">
      <h4>How we got this score</h4>
      <p class="plain-intro">
        Every link starts in the middle. Each clue we find pushes the score up (more risky) or down (less risky);
        stronger clues push harder. Under 35 counts as safe, 70 and over as likely phishing.
      </p>
      ${analyst ? `<p class="explain-note">A reviewer marked this ${analyst.scope === "domain" ? "website" : "link"} as <strong>${esc(analyst.label)}</strong>${analyst.note ? ` (“${esc(analyst.note)}”)` : ""}, so their decision is shown instead of ours. Our own check said ${esc(humanVerdictTitle(engine.automatic?.classification).toLowerCase())} (${esc(engine.automatic?.risk_score ?? "?")}/100).</p>` : ""}
      <div class="clue-columns">
        <div>
          <p class="clue-heading">Made it more risky</p>
          ${raised.length ? `<ul class="clue-list">${raised.slice(0, 6).map(buildClueRow).join("")}</ul>` : '<p class="clue-empty">Nothing worrying found.</p>'}
        </div>
        <div>
          <p class="clue-heading">Made it less risky</p>
          ${lowered.length ? `<ul class="clue-list">${lowered.slice(0, 6).map(buildClueRow).join("")}</ul>` : '<p class="clue-empty">No reassuring signs found.</p>'}
        </div>
      </div>
      ${floors.map((floor) => `<p class="explain-note">Always treated as at least “${esc(humanVerdictTitle(floor.minimum).toLowerCase())}”: ${esc(floor.reason)}</p>`).join("")}
    </section>
  `;
}

function buildPlainSummary(classification, contentAnalysis, redirectAnalysis) {
  if (classification === "safe") {
    return "No strong warning signs were found, but no check is a guarantee. If it asks you to log in or pay, open the site yourself by typing its address.";
  }
  if (classification === "suspicious") {
    if (contentAnalysis?.login_form_detected || contentAnalysis?.password_field_detected) {
      return "Be careful with this link. It looks like it may ask for account details.";
    }
    return "Be careful with this link. It shows warning signs often seen in suspicious or misleading pages.";
  }
  if (redirectAnalysis?.cross_domain_redirect_detected) {
    return "This link looks risky and jumps through other destinations, which is common in phishing.";
  }
  return "This link looks risky. Avoid entering passwords, payment details, or personal information.";
}

function renderBatchResults(data) {
  currentBatchData = {
    summary: data.summary || {},
    results: Array.isArray(data.results) ? data.results : [],
  };

  if (!currentBatchData.results.length) {
    batchResults.innerHTML = '<p class="muted">No URLs were analyzed from this file.</p>';
    return;
  }

  renderBatchWorkspace();
}

function renderBatchWorkspace() {
  if (!currentBatchData) {
    batchResults.innerHTML = '<p class="muted">No batch upload yet.</p>';
    return;
  }

  const summary = currentBatchData.summary || {};
  const results = getFilteredBatchResults();
  const visibleCount = results.length;
  const isJob = Boolean(currentBatchData.jobId);
  const totalCount = isJob ? currentBatchData.totalMatching : currentBatchData.results.length;
  const filterLabel = humanBatchFilter(batchFilterValue);

  batchResults.innerHTML = `
    <div class="batch-results-header">
      <div>
        <p class="section-kicker">List results</p>
        <h2>${esc(isJob && currentBatchData.job && currentBatchData.job.source_name ? `Results for ${currentBatchData.job.source_name}` : "Your results")}</h2>
        <p class="panel-copy">${totalCount.toLocaleString()} link${totalCount === 1 ? "" : "s"}${batchFilterValue === "all" ? "" : ` marked “${filterLabel.toLowerCase()}”`}. ${isJob && totalCount > visibleCount ? "Download the file to get every row. " : ""}Tap “Show why” under a link to see the reasons.</p>
      </div>
      <div class="meta-strip">
        <span class="meta-pill">${isJob && currentBatchData.job.processed < currentBatchData.job.total
          ? `${currentBatchData.job.processed.toLocaleString()} of ${currentBatchData.job.total.toLocaleString()} checked`
          : `${Number(summary.total_urls || currentBatchData.results.length).toLocaleString()} checked`}</span>
        <span class="meta-pill">${summary.safe || 0} look safe</span>
        <span class="meta-pill">${summary.suspicious || 0} be careful</span>
        <span class="meta-pill">${summary.phishing || 0} likely phishing</span>
      </div>
    </div>
    <div class="batch-summary-cards">
      ${buildBatchSummaryCards(summary)}
    </div>
    <div class="batch-insights-grid">
      ${buildBatchInsights(results)}
    </div>
    <div class="batch-toolbar">
      <label class="batch-control">
        <span>Show</span>
        <select id="batch-filter">
          <option value="all">All results</option>
          <option value="phishing">Likely phishing</option>
          <option value="suspicious">Be careful</option>
          <option value="safe">Looks safe</option>
          ${isJob ? '<option value="failed">Could not analyze</option>' : ""}
        </select>
      </label>
      <label class="batch-control">
        <span>Sort</span>
        <select id="batch-sort">
          <option value="score_desc">Most risky first</option>
          <option value="score_asc">Least risky first</option>
          <option value="model_desc">Link-pattern score first</option>
          <option value="url_asc">Link A–Z</option>
        </select>
      </label>
      <button id="batch-export-button" type="button" class="secondary">Download CSV</button>
      ${isJob ? '<button id="batch-export-jsonl-button" type="button" class="secondary">Download for developers (JSON)</button>' : ""}
    </div>
    <div class="batch-table-wrap">
      <table class="batch-table">
        <thead>
          <tr>
            <th>Link</th>
            <th>Result</th>
            <th>Score</th>
            <th title="How phishing-like the address itself looks to the trained model">Link pattern</th>
            <th>Similar links</th>
          </tr>
        </thead>
        <tbody>
          ${results.length ? results
            .slice(0, batchShownCount)
            .map(
              (item) => `
                <tr class="batch-row-main">
                  <td class="batch-url-cell" title="${esc(item.url)}">
                    <div class="batch-url-block">
                      <span class="batch-url-primary">${esc(item.url)}</span>
                      <span class="batch-url-secondary">${esc(item.error || topRuleReason(item.score_breakdown))}</span>
                    </div>
                  </td>
                  <td><span class="risk-pill ${statusClass(item.classification)}">${item.classification ? esc(humanVerdictTitle(item.classification)) : "Couldn't check"}</span></td>
                  <td><span class="batch-score-value">${item.risk_score ?? "—"}${item.risk_score == null ? "" : "/100"}</span></td>
                  <td>${formatModelRisk(item.ml_analysis)}</td>
                  <td>${esc(item.similar_group_size ?? 0)}</td>
                </tr>
                <tr class="batch-row-detail">
                  <td colspan="5">
                    <details class="batch-detail-toggle">
                      <summary>Show why</summary>
                      <div class="batch-detail-grid">
                        <div class="batch-detail-card">
                          <p class="section-kicker">Main warning signs</p>
                          <div class="batch-signal-list">
                            ${buildBatchRuleSignals(item.score_breakdown)}
                          </div>
                        </div>
                        <div class="batch-detail-card">
                          <p class="section-kicker">What the link-pattern model noticed</p>
                          <div class="batch-signal-list">
                            ${buildBatchModelSignals(item.ml_analysis)}
                          </div>
                        </div>
                      </div>
                    </details>
                  </td>
                </tr>
              `
            )
            .join("") : `
              <tr>
                <td colspan="5">
                  <div class="batch-empty-state">
                    <p class="factor-title">No rows match this filter</p>
                    <p class="factor-impact">Try another result filter or sort option to bring rows back into view.</p>
                  </div>
                </td>
              </tr>
            `}
        </tbody>
      </table>
    </div>
    ${results.length > batchShownCount ? `<div class="batch-more"><button type="button" class="secondary" id="batch-show-more">Show ${Math.min(BATCH_PAGE, results.length - batchShownCount)} more</button> <span class="muted">${batchShownCount.toLocaleString()} of ${results.length.toLocaleString()} shown</span></div>` : ""}
  `;

  bindBatchControls();
}

async function loadModelReport() {
  if (!modelReportPanel) {
    return;
  }

  modelReportPanel.innerHTML = "";

  try {
    const response = await fetch("/api/model-report");
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Unable to load model summary.");
    }

    modelReportPanel.innerHTML = buildAccuracyNote(data.model_report || {});
  } catch (error) {
    modelReportPanel.innerHTML = `<p class="plain-footnote">Accuracy figures are unavailable right now (${esc(error.message)}).</p>`;
  }
}

async function loadThreatLens() {
  if (!threatLensPanel) {
    return;
  }

  threatLensPanel.innerHTML = buildEmptyStateCard(
    "ThreatLens",
    "",
    "Loading saved threat patterns...",
    true
  );

  try {
    const response = await fetch(`/api/threatlens?range=${encodeURIComponent(currentThreatLensRange)}`);
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Unable to load ThreatLens.");
    }

    threatLensPanel.innerHTML = buildThreatLensPanel(data.threatlens || {});
    bindThreatLensControls();
  } catch (error) {
    threatLensPanel.innerHTML = `
      <div class="result-card">
        <p class="section-kicker">ThreatLens</p>
        <p class="factor-title">ThreatLens is unavailable right now</p>
        <p class="factor-impact">${esc(error.message)}</p>
      </div>
    `;
  }
}

function buildThreatLensPanel(summary) {
  const overview = summary.overview || {};
  if (!Number(overview.total_scans)) {
    return `<p class="empty-hint">Nothing saved yet. Check a list of links with “Save the results” ticked, and ThreatLens will show what they have in common here.</p>`;
  }
  const classifications = summary.classification_breakdown || {};
  const topTheme = firstThreatLensLabel(summary.top_themes, "No theme yet");
  const topCategory = firstThreatLensLabel(summary.top_categories, "No category yet");
  const topGroups = Array.isArray(summary.top_similar_groups) ? summary.top_similar_groups : [];
  const themeGroups = Array.isArray(summary.theme_groups) ? summary.theme_groups : [];
  const classificationShares = Array.isArray(summary.classification_shares) ? summary.classification_shares : [];
  const topBrandTargets = Array.isArray(summary.top_brand_targets) ? summary.top_brand_targets : [];
  const campaignSpotlights = Array.isArray(summary.campaign_spotlights) ? summary.campaign_spotlights : [];
  const trend = Array.isArray(summary.daily_trend) ? summary.daily_trend : [];
  const trendChange = summary.trend_change || {};
  const rangeLabel = summary.range_label || "All saved activity";

  return `
    <div class="threatlens-shell">
      <div class="result-card threatlens-summary-card">
        <div class="threatlens-summary-head">
          <div>
            <p class="section-kicker">ThreatLens</p>
            <p class="threatlens-summary-copy">${esc(summary.generated_summary || "ThreatLens will summarize saved results here.")}</p>
          </div>
          <div class="threatlens-actions">
            <label class="batch-control threatlens-range-control">
              <span>Window</span>
              <select id="threatlens-range">
                <option value="all">All saved activity</option>
                <option value="30">Last 30 days</option>
                <option value="7">Last 7 days</option>
              </select>
            </label>
            <a class="report-link" href="/api/threatlens/download?range=${encodeURIComponent(currentThreatLensRange)}">Download ThreatLens report</a>
            <a class="report-link needs-analyst" href="/api/stix/feed?range=${encodeURIComponent(currentThreatLensRange)}" title="Every phishing and suspicious website in this window, as a STIX 2.1 file other security tools can import. Websites marked safe by a reviewer are left out.">Export for security tools (STIX)</a>
          </div>
        </div>
        <p class="helper-copy threatlens-helper">
          This view reads saved scan history. Private one-off checks stay out of it. Current window: ${rangeLabel}.
        </p>
      </div>

      <div class="threatlens-metrics">
        ${buildThreatLensMetric("Saved scans", overview.total_scans || 0, "Saved analysis records")}
        ${buildThreatLensMetric("Likely phishing", classifications.phishing || 0, "High-risk results in history")}
        ${buildThreatLensMetric("Top category", topCategory, "Highest-level threat category")}
        ${buildThreatLensMetric("Activity trend", trendChange.label || "No saved trend yet", "Compared with the earlier saved window")}
      </div>

      <div class="result-grid result-grid-secondary">
        <section class="result-card">
          <p class="section-kicker">Threat summary</p>
          <p class="threatlens-briefing">${esc(summary.weekly_briefing || "ThreatLens will generate a weekly-style summary here once saved results build up.")}</p>
          <div class="dataset-name-list">
            ${buildThreatLensPills(summary.top_categories)}
          </div>
        </section>
        <section class="result-card">
          <p class="section-kicker">Result mix</p>
          ${buildThreatLensShareList(classificationShares)}
        </section>
      </div>

      <div class="result-grid result-grid-secondary">
        <section class="result-card">
          <p class="section-kicker">Groups to watch</p>
          ${buildThreatLensSpotlights(campaignSpotlights)}
        </section>
        <section class="result-card">
          <p class="section-kicker">Top repeated groups</p>
          ${buildThreatLensGroups(topGroups)}
        </section>
      </div>

      <div class="result-grid result-grid-secondary">
        <section class="result-card">
          <p class="section-kicker">Activity over time</p>
          ${buildThreatLensTrendChart(trend)}
        </section>
        <section class="result-card">
          <p class="section-kicker">Common scam themes</p>
          ${buildThreatLensThemeGroups(themeGroups)}
        </section>
      </div>

      <div class="result-grid result-grid-secondary">
        <section class="result-card">
          <p class="section-kicker">Repeated patterns</p>
          ${buildThreatLensCountList(summary.top_risk_signals, "No repeated warning signs yet.")}
        </section>
        <section class="result-card">
          <p class="section-kicker">Names used on pages</p>
          ${buildThreatLensCountList(topBrandTargets, "No brand targets were detected in this window.")}
        </section>
      </div>

      <div class="result-grid result-grid-secondary">
        <section class="result-card">
          <p class="section-kicker">Common warning clues</p>
          ${buildThreatLensInsightList(summary.top_risk_insights, "No shared risk insights yet.")}
        </section>
        <section class="result-card">
          <p class="section-kicker">What this tells you</p>
          <p class="factor-impact">ThreatLens keeps this section focused on the patterns that repeat most often in the selected window. It is meant to show what is recurring, not everything that was ever seen.</p>
        </section>
      </div>
    </div>
  `;
}

function bindThreatLensControls() {
  const rangeSelect = document.getElementById("threatlens-range");
  if (!rangeSelect) {
    return;
  }

  rangeSelect.value = currentThreatLensRange;
  rangeSelect.addEventListener("change", () => {
    currentThreatLensRange = rangeSelect.value;
    loadThreatLens();
  });
}

function buildThreatLensMetric(label, value, copy) {
  return `
    <article class="batch-summary-card threatlens-metric-card">
      <p class="fact-label">${esc(label)}</p>
      <p class="batch-summary-value">${esc(value)}</p>
      <p class="factor-impact">${esc(copy)}</p>
    </article>
  `;
}

function buildEmptyStateCard(kicker, title, copy, compact = false) {
  return `
    <article class="empty-state-card${compact ? " compact-empty-state" : ""}">
      <p class="section-kicker">${esc(kicker)}</p>
      ${title ? `<h3 class="empty-state-title">${esc(title)}</h3>` : ""}
      <p class="empty-state-copy">${esc(copy)}</p>
    </article>
  `;
}

function buildThreatLensShareList(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) {
    return '<p class="factor-impact">No saved share data yet.</p>';
  }

  return `
    <div class="factor-list">
      ${rows
        .map(
          (item) => `
            <div class="candidate-model-row threatlens-share-row">
              <div class="threatlens-trend-row-head">
                <p class="factor-title">${esc(item.label)}</p>
                <p class="threatlens-inline-meta">${item.count} · ${item.pct}%</p>
              </div>
              <div class="threatlens-bar-track">
                <div class="threatlens-bar-fill" style="width: ${Math.max(8, item.pct)}%"></div>
              </div>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function buildThreatLensSpotlights(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) {
    return '<p class="factor-impact">No standout groups yet. Save more scans and ThreatLens will highlight the strongest repeated patterns here.</p>';
  }

  return `
    <div class="threatlens-spotlight-grid">
      ${rows
        .map(
          (item) => `
            <article class="batch-summary-card threatlens-spotlight-card">
              <p class="section-kicker">Spotlight</p>
              <p class="factor-title">${esc(item.headline)}</p>
              <p class="batch-insight-value">${item.size} related link${item.size === 1 ? "" : "s"}</p>
              <p class="factor-impact">${esc(item.grouping_reason)}</p>
              <div class="dataset-name-list threatlens-chip-list">
                <span class="meta-pill">${sentenceCase(item.classification)}</span>
                <span class="meta-pill">${esc(item.top_signal)}</span>
              </div>
              <p class="example-url">${esc(item.example_url || "")}</p>
            </article>
          `
        )
        .join("")}
    </div>
  `;
}

function buildThreatLensGroups(groups) {
  const items = Array.isArray(groups) ? groups : [];
  if (!items.length) {
    return '<p class="factor-impact">No saved groups yet. Once saved phishing-style links build up, ThreatLens will surface the biggest repeated patterns here.</p>';
  }

  return `
    <div class="factor-list">
      ${items
        .map(
          (group) => `
            <div class="candidate-model-row threatlens-group-row">
              <div>
                <p class="factor-title">${group.size} related link${group.size === 1 ? "" : "s"} · ${sentenceCase(group.classification)}</p>
                <div class="dataset-name-list threatlens-chip-list">
                  <span class="meta-pill">${esc(group.category || "General phishing")}</span>
                  <span class="meta-pill">${esc(group.theme || "General phishing")}</span>
                </div>
                <p class="factor-impact">${esc(group.grouping_reason)}</p>
                <p class="threatlens-inline-meta">
                  First seen ${formatShortDate(group.first_seen)} · Latest seen ${formatShortDate(group.latest_seen)}
                </p>
              </div>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function buildThreatLensThemeGroups(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) {
    return '<p class="factor-impact">No scam themes have repeated enough yet.</p>';
  }

  return `
    <div class="factor-list">
      ${rows
        .map(
          (item) => `
            <div class="candidate-model-row threatlens-theme-row">
              <div class="threatlens-trend-row-head">
                <p class="factor-title">${esc(item.label)}</p>
                <p class="threatlens-inline-meta">${item.count} total</p>
              </div>
              <div class="threatlens-bar-track">
                <div class="threatlens-bar-fill" style="width: ${Math.max(8, Math.min(item.count * 18, 100))}%"></div>
              </div>
              <p class="factor-impact">
                ${item.phishing} phishing · ${item.suspicious} suspicious · ${item.safe} safe
              </p>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function buildThreatLensTrendChart(trend) {
  const items = Array.isArray(trend) ? trend : [];
  if (!items.length) {
    return '<p class="factor-impact">No saved scan history yet for trend analysis.</p>';
  }

  const maxTotal = Math.max(...items.map((item) => Number(item.total || 0)), 1);

  return `
    <div class="factor-list threatlens-trend-list">
      ${items
        .map(
          (item) => `
            <div class="candidate-model-row threatlens-trend-row">
              <div class="threatlens-trend-row-head">
                <p class="factor-title">${formatShortDate(item.date)}</p>
                <p class="threatlens-inline-meta">${item.total} total</p>
              </div>
              <div class="threatlens-bar-track">
                <div class="threatlens-bar-fill" style="width: ${Math.max(8, Math.round((Number(item.total || 0) / maxTotal) * 100))}%"></div>
              </div>
              <div>
                <p class="factor-impact">
                  ${item.phishing} phishing · ${item.suspicious} suspicious · ${item.safe} safe
                </p>
              </div>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function buildThreatLensCountList(items, emptyCopy) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) {
    return `<p class="factor-impact">${emptyCopy}</p>`;
  }

  return `
    <div class="factor-list">
      ${rows
        .map(
          (item) => `
            <div class="factor-row">
              <span class="factor-icon factor-warn">i</span>
              <div class="factor-copy">
                <p class="factor-title">${esc(item.label)}</p>
                <p class="factor-impact">${item.count} saved link${item.count === 1 ? "" : "s"}</p>
              </div>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function buildThreatLensInsightList(items, emptyCopy) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) {
    return `<p class="factor-impact">${emptyCopy}</p>`;
  }

  return `
    <div class="factor-list">
      ${rows
        .map(
          (item) => `
            <div class="factor-row">
              <span class="factor-icon factor-bad">!</span>
              <div class="factor-copy">
                <p class="factor-title">${esc(item.label)}</p>
                <div class="threatlens-inline-bar">
                  <div class="threatlens-inline-bar-fill" style="width: ${Math.max(12, Math.min(item.count * 12, 100))}%"></div>
                </div>
                <p class="factor-impact">${item.count} saved link${item.count === 1 ? "" : "s"} showed this pattern</p>
              </div>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function firstThreatLensLabel(items, fallback) {
  if (!Array.isArray(items) || !items.length) {
    return fallback;
  }
  return items[0].label || fallback;
}

function buildThreatLensPills(items) {
  const rows = Array.isArray(items) ? items.slice(0, 4) : [];
  if (!rows.length) {
    return "";
  }

  return rows
    .map((item) => `<span class="meta-pill">${esc(item.label)}</span>`)
    .join("");
}

function setAnalyzeButtonState(isLoading) {
  analyzeButton.disabled = isLoading;
  analyzeButton.textContent = isLoading ? "Checking…" : "Check link";
}

function setBatchButtonState(isLoading) {
  batchAnalyzeButton.disabled = isLoading;
  batchAnalyzeButton.textContent = isLoading ? "Checking…" : "Check file";
}

function prepareUrl(rawValue) {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return { ok: false, message: "Enter a URL or link to analyze." };
  }

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  try {
    const parsed = new URL(withScheme);
    if (!parsed.hostname || !looksLikeLinkTarget(parsed.hostname)) {
      return {
        ok: false,
        message: "Enter a full URL or link, such as https://example.com",
      };
    }
    return { ok: true, url: parsed.toString() };
  } catch (_error) {
    return {
      ok: false,
      message: "Enter a full URL or link, such as https://example.com",
    };
  }
}

function looksLikeLinkTarget(hostname) {
  if (!hostname) {
    return false;
  }
  if (hostname === "localhost") {
    return true;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return true;
  }
  return hostname.includes(".");
}

function buildRingMetrics(score) {
  const dashArray = 226;
  const normalizedScore = Math.max(0, Math.min(score, 100));
  const dashOffset = dashArray - (normalizedScore / 100) * dashArray;
  return { dashArray, dashOffset };
}

function buildRiskRows(scoreBreakdown) {
  if (!scoreBreakdown.length) {
    return `
      <div class="factor-row">
        <span class="factor-icon factor-good">✓</span>
        <div class="factor-copy">
          <p class="factor-title">No major risk signals</p>
          <p class="factor-impact">This link did not trigger any strong warning signs in the available checks.</p>
        </div>
      </div>
    `;
  }

  return scoreBreakdown
    .map((item) => {
      const toneClass = item.points >= 12 ? "factor-bad" : "factor-warn";
      return `
        <div class="factor-row">
          <span class="factor-icon ${toneClass}">!</span>
          <div class="factor-copy">
            <div class="factor-title-row">
              <p class="factor-title">${esc(item.title || item.reason)}</p>
              <span class="tooltip-wrap" tabindex="0">
                <span class="tooltip-trigger" aria-label="Why this matters">?</span>
                <span class="tooltip-bubble">
                  ${esc(item.impact || item.reason)}
                </span>
              </span>
            </div>
            <p class="factor-impact">${esc(item.reason)}</p>
          </div>
          <span class="factor-points">+${item.points}</span>
        </div>
      `;
    })
    .join("");
}

function buildMlSummary(mlAnalysis, ruleClassification, ruleRiskScore) {
  if (mlAnalysis.status !== "available") {
    return `
      <p class="factor-impact">${esc(mlAnalysis.notes || "The AI explanation is unavailable right now.")}</p>
    `;
  }

  const signals = Array.isArray(mlAnalysis.top_signals) ? mlAnalysis.top_signals : [];
  const raisesRisk = signals.filter((signal) => signal.direction === "raises risk");
  const lowersRisk = signals.filter((signal) => signal.direction !== "raises risk");

  return `
    <div class="ml-probability-row">
      <span class="risk-pill ${statusClass(mlAnalysis.predicted_classification)}">
        ${sentenceCase(mlAnalysis.predicted_classification)}
      </span>
      <p class="ml-probability">${mlAnalysis.prediction_probability}% AI risk</p>
      <span class="meta-pill">${sentenceCase(mlAnalysis.confidence_label || "unknown confidence")}</span>
    </div>
    <div class="ml-comparison-grid">
      <div class="fact-item">
        <p class="fact-label">AI check</p>
        <p class="fact-value">${esc(mlAnalysis.model_name || "Unknown")}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Reasoning style</p>
        <p class="fact-value">${humanizeMethod(mlAnalysis.explanation_method)}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Data used</p>
        <p class="fact-value">${esc(mlAnalysis.training_source || "Unknown")}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Training rows</p>
        <p class="fact-value">${esc(mlAnalysis.training_samples || "Unknown")}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">AI version</p>
        <p class="fact-value">${esc(mlAnalysis.model_version || "Unknown")}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Confidence tuning</p>
        <p class="fact-value">${sentenceCase(mlAnalysis.calibration_method || "unknown")}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Risk cutoffs</p>
        <p class="fact-value">${formatThresholds(mlAnalysis.decision_thresholds)}</p>
      </div>
    </div>
    ${buildEvaluationGrid(mlAnalysis.evaluation)}
    ${buildAgreementPanel(mlAnalysis, ruleClassification, ruleRiskScore)}
    <div class="ml-meta-row">
      <span class="meta-pill">Method: ${humanizeMethod(mlAnalysis.explanation_method)}</span>
      <span class="meta-pill ${mlAnalysis.shap_status === "available" ? "ml-pill-ready" : "ml-pill-pending"}">
        Explanation: ${sentenceCase(mlAnalysis.shap_status || "unavailable")}
      </span>
    </div>
    <p class="factor-impact">${esc(mlAnalysis.notes || "")}</p>
    <div class="ml-signal-sections">
      ${buildSignalSection("Why the AI was concerned", raisesRisk, "These pushed the AI toward a higher-risk verdict.")}
      ${buildSignalSection("Why the AI was less concerned", lowersRisk, "These gave the AI reasons to be less concerned.")}
    </div>
    <details class="advanced-details">
      <summary>Technical AI details</summary>
      <div class="advanced-detail-grid">
        ${buildFeatureVectorRows(mlAnalysis.feature_vector)}
      </div>
    </details>
  `;
}

function buildCompactMlSummary(mlAnalysis, ruleClassification, ruleRiskScore) {
  if (mlAnalysis.status !== "available") {
    return `
      <p class="factor-impact">${esc(mlAnalysis.notes || "The AI check is unavailable right now.")}</p>
    `;
  }

  const agrees =
    (mlAnalysis.predicted_classification || "unknown") === ruleClassification;
  const leadingSignal =
    Array.isArray(mlAnalysis.top_signals) && mlAnalysis.top_signals.length
      ? mlAnalysis.top_signals[0]
      : null;

  return `
    <div class="ml-hero-row">
      <div>
        <p class="section-kicker">AI view</p>
        <p class="ml-hero-title">${humanVerdictTitle(mlAnalysis.predicted_classification || "suspicious")}</p>
      </div>
      <div class="ml-hero-score">
        <p class="ml-hero-value">${mlAnalysis.prediction_probability}%</p>
        <p class="ml-hero-label">AI risk</p>
      </div>
    </div>
    <div class="signal-meter ml-hero-meter">
      <div class="signal-meter-fill signal-meter-neutral" style="width: ${Math.max(8, Math.min(Number(mlAnalysis.prediction_probability || 0), 100))}%"></div>
    </div>
    <div class="ml-probability-row">
      <span class="risk-pill ${statusClass(mlAnalysis.predicted_classification)}">
        ${sentenceCase(mlAnalysis.predicted_classification)}
      </span>
      <p class="ml-probability">${agrees ? "Matches the main result" : "Does not fully match the main result"}</p>
      <span class="meta-pill">${sentenceCase(mlAnalysis.confidence_label || "unknown confidence")}</span>
    </div>
    <div class="fact-grid compact-fact-grid">
      ${buildFactItem(["AI check", mlAnalysis.model_name || "Unknown"])}
      ${buildFactItem(["Reasoning style", humanizeMethod(mlAnalysis.explanation_method)])}
      ${buildFactItem(["Confidence", sentenceCase(mlAnalysis.confidence_label || "unknown")])}
      ${buildFactItem(["Main score", `${ruleRiskScore}/100`])}
    </div>
    ${
      leadingSignal
        ? `
          <div class="compact-ml-note">
            <p class="factor-title">Biggest AI signal: ${esc(leadingSignal.label)}</p>
            <p class="factor-impact">${esc(leadingSignal.description)}</p>
            ${buildSignalBar(leadingSignal, { compact: true })}
          </div>
        `
        : `<p class="factor-impact">${esc(mlAnalysis.notes || "No standout model signals were returned.")}</p>`
    }
  `;
}

// Plain "How accurate is this?" note; the full technical report is folded away.
function buildAccuracyNote(report) {
  const evaluation = report.evaluation || {};
  const recall = Number(evaluation.recall);
  const falseAlarms = Number(evaluation.false_positive_rate);
  const known = Number.isFinite(recall) && Number.isFinite(falseAlarms);
  const inTen = (value) => Math.max(0, Math.min(10, Math.round(value * 10)));
  const inHundred = (value) => Math.max(0, Math.round(value * 100));
  return `
    <section class="plain-section accuracy">
      <h4>How accurate is this?</h4>
      ${
        known
          ? `<p>In our tests on websites the checker had never seen, it caught about <strong>${inTen(recall)} in 10</strong> phishing links,
             and wrongly warned about roughly <strong>${inHundred(falseAlarms)} in 100</strong> safe links.
             Opening the page (live check) usually makes the answer more reliable.</p>`
          : "<p>The learned model isn't loaded, so only the basic rule checks are running. Results are less reliable.</p>"
      }
      <details class="tech-details">
        <summary>Full accuracy report <span>for security teams</span></summary>
        <div class="tech-details-body">${buildModelReportPanel(report)}</div>
      </details>
    </section>
  `;
}

function buildModelReportPanel(report) {
  const evaluation = report.evaluation || {};
  const trainingSamples = report.training_samples ?? "Unknown";
  const trainRows = evaluation.train_samples ?? "Unknown";
  const testRows = evaluation.test_samples ?? "Unknown";
  const sizes = report.split_sizes;
  const splitLabel = sizes
    ? `By domain: ${Number(sizes.train?.samples || 0).toLocaleString()} train · ${Number(sizes.validation?.samples || 0).toLocaleString()} validation · ${Number(sizes.test?.samples || 0).toLocaleString()} test`
    : Number.isFinite(Number(trainRows)) && Number.isFinite(Number(testRows))
      ? buildSplitLabel(Number(trainRows), Number(testRows))
      : "Unknown split";

  return `
    <div class="model-report-card">
      <div class="model-report-header">
        <div>
          <p class="section-kicker">AI Quality</p>
          <h3 class="model-report-title">Current AI snapshot</h3>
          <p class="model-report-copy">
            A simple health check for the AI layer behind the scanner, with deeper benchmark details tucked below.
          </p>
        </div>
        <span class="meta-pill model-report-pill">${trainingSamples} rows</span>
      </div>

      <div class="ml-comparison-grid">
        <div class="fact-item">
          <p class="fact-label">AI check</p>
          <p class="fact-value">${esc(report.model_name || "Unknown")}</p>
        </div>
        <div class="fact-item">
          <p class="fact-label">Reasoning</p>
          <p class="fact-value">${report.status === "available" ? "SHAP" : "Fallback explanation"}</p>
        </div>
        <div class="fact-item">
          <p class="fact-label">Dataset</p>
          <p class="fact-value">${esc(report.training_source || "Unknown")}</p>
        </div>
        <div class="fact-item">
          <p class="fact-label">Data split</p>
          <p class="fact-value">${esc(splitLabel)}</p>
        </div>
        <div class="fact-item">
          <p class="fact-label">Risk cutoffs</p>
          <p class="fact-value">${formatThresholds(report.decision_thresholds)}</p>
        </div>
      </div>
      <div class="model-health-grid">
        ${buildModelHealthCard("Phishing caught", formatPercent(evaluation.recall), "Test split, unseen domains (suspicious or worse)")}
        ${buildModelHealthCard("False alarms", formatPercent(evaluation.false_positive_rate), "Legitimate test URLs flagged")}
        ${buildModelHealthCard("Datasets", report.dataset_count ?? 1, "Tracked local sources")}
        ${buildModelHealthCard("Benchmark runs", report.history_count ?? 0, "Model history captured")}
      </div>
      <div class="compact-ml-note model-health-note">
        <p class="factor-title">Strengthening over time</p>
        <p class="factor-impact">${buildModelProgressNarrative(report, evaluation)}</p>
      </div>
      ${buildEvaluationGrid(evaluation)}
      ${buildEngineEvaluation(report)}

      <details class="advanced-details model-report-details">
        <summary>Full AI report</summary>
        ${buildConfusionMatrix(evaluation)}
        <div class="model-report-grid">
          <section class="model-report-section">
            <p class="section-kicker">Strongest AI signals</p>
            <div class="factor-list">${buildGlobalFeatureRows(report.global_top_features)}</div>
          </section>
          <section class="model-report-section">
            <p class="section-kicker">Training details</p>
            <div class="fact-grid">
              ${buildFactItem(["AI version", report.model_version || "Unknown"])}
              ${buildFactItem(["Trained at", formatTimestamp(report.trained_at)])}
              ${buildFactItem(["Calibration", sentenceCase(report.calibration_method || "unknown")])}
              ${buildFactItem(["Datasets used", report.dataset_count ?? 1])}
              ${buildFactItem(["Benchmark runs saved", report.history_count ?? 0])}
            </div>
            ${buildDatasetNames(report.dataset_names)}
            <div class="factor-list model-candidate-list">
              ${buildCandidateModelRows(report.candidate_models)}
            </div>
            ${buildBenchmarkHistory(report.history)}
            <div class="model-report-actions">
              <a class="report-link" href="/api/model-report/download">Download AI report</a>
            </div>
          </section>
        </div>
      </details>
    </div>
  `;
}

function formatPercent(value) {
  if (value === undefined || value === null || Number.isNaN(Number(value))) {
    return "Unknown";
  }
  return `${(Number(value) * 100).toFixed(1)}%`;
}

function buildEngineEvaluation(report) {
  const comparison = Array.isArray(report.test_comparison) ? report.test_comparison : [];
  if (!comparison.length) {
    return "";
  }
  const external = (report.external_evaluation && report.external_evaluation.sets) || [];
  const adversarial = report.adversarial || null;
  const protocol = report.protocol || {};
  return `
    <section class="engine-evaluation">
      <p class="section-kicker">Fused risk engine · untouched test split (unseen domains)</p>
      <div class="batch-table-wrap">
        <table class="batch-table">
          <thead><tr><th>System</th><th>Caught (flagged)</th><th>False alarms</th><th>Caught (phishing verdict)</th><th>False alarms</th></tr></thead>
          <tbody>
            ${comparison
              .map(
                (row) => `<tr><td>${esc(row.system)}</td><td>${formatPercent(row.suspicious_or_worse?.recall)}</td><td>${formatPercent(row.suspicious_or_worse?.false_positive_rate)}</td><td>${formatPercent(row.phishing_level?.recall)}</td><td>${formatPercent(row.phishing_level?.false_positive_rate)}</td></tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>
      ${
        external.length
          ? `
        <p class="section-kicker">Newer samples and real-world pages</p>
        <div class="batch-table-wrap">
          <table class="batch-table">
            <thead><tr><th>Set</th><th>URLs</th><th>Measure</th><th>Fused engine</th><th>Old rule score</th></tr></thead>
            <tbody>
              ${external
                .map(
                  (row) => `<tr><td>${esc(row.description)}</td><td>${esc(Number(row.samples).toLocaleString())}</td><td>${row.metric === "recall" ? "Phishing caught" : "Legitimate flagged"}</td><td>${formatPercent(row.fused?.suspicious_or_worse)}</td><td>${formatPercent(row.legacy_rules?.suspicious_or_worse)}</td></tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>`
          : ""
      }
      ${adversarial ? `<p class="factor-impact">Adversarial suite: <strong>${esc(adversarial.passed)} of ${esc(adversarial.cases)}</strong> evasion and control cases pass (homoglyphs, lookalikes, misleading subdomains, encoded paths, IP tricks, official pages).</p>` : ""}
      <details class="advanced-details">
        <summary>How it was evaluated</summary>
        <ul class="evidence-notes">
          ${Object.entries(protocol).map(([key, value]) => `<li><strong>${esc(sentenceCase(key.replaceAll("_", " ")))}:</strong> ${esc(value)}</li>`).join("")}
        </ul>
      </details>
    </section>
  `;
}

function buildRiskEngineSection(engine) {
  if (!engine || !engine.engine) {
    return "";
  }
  const components = Array.isArray(engine.components) ? engine.components : [];
  const floors = Array.isArray(engine.floors_applied) ? engine.floors_applied : [];
  if (engine.engine !== "fused") {
    return `
      <section class="result-card engine-card">
        <p class="section-kicker">How the score was built</p>
        <p class="factor-impact">${esc(engine.notes || "Rule score only.")} Rule points: ${esc(engine.rule_score)} (suspicious from 35, phishing from 70).</p>
        ${floors.map((floor) => `<p class="engine-floor">Minimum verdict ${esc(floor.minimum)}: ${esc(floor.reason)}</p>`).join("")}
      </section>
    `;
  }
  const scale = Math.max(1, ...components.map((component) => Math.abs(Number(component.log_odds) || 0)));
  const rows = components
    .filter((component) => Math.abs(Number(component.log_odds) || 0) >= 0.01 || (component.items || []).length)
    .map((component) => {
      const value = Number(component.log_odds) || 0;
      const width = Math.min(100, (Math.abs(value) / scale) * 100);
      const items = (component.items || [])
        .slice(0, 6)
        .map((item) => {
          const weight = Number(item.log_odds) || 0;
          const detail = item.reason || item.description || "";
          const adjusted = item.expert_log_odds !== undefined ? ` (was ${Number(item.expert_log_odds).toFixed(2)} before reviews)` : "";
          return `<li><span class="engine-item-weight ${weight >= 0 ? "raises" : "lowers"}">${weight >= 0 ? "+" : ""}${weight.toFixed(2)}</span><span><strong>${esc(item.label)}</strong>${detail ? ` · ${esc(detail)}` : ""}${esc(adjusted)}</span></li>`;
        })
        .join("");
      return `
        <div class="engine-row">
          <div class="engine-row-head">
            <p class="factor-title">${esc(component.label)} <span class="engine-kind engine-kind-${esc(component.kind)}">${component.kind === "learned" ? "learned" : component.kind === "learned_from_reviews" ? "adjusted by reviews" : "fixed weight"}</span></p>
            <span class="engine-value ${value >= 0 ? "raises" : "lowers"}">${value >= 0 ? "+" : ""}${value.toFixed(2)}</span>
          </div>
          <div class="engine-bar"><span class="${value >= 0 ? "raises" : "lowers"}" style="width:${width.toFixed(1)}%"></span></div>
          ${items ? `<ul class="engine-items">${items}</ul>` : ""}
        </div>
      `;
    })
    .join("");
  const thresholds = engine.thresholds || {};
  return `
    <section class="result-card engine-card">
      <div class="engine-head">
        <div>
          <p class="section-kicker">How the score was built</p>
          <p class="factor-impact">Each part adds evidence (log-odds). Positive values raise risk, negative values lower it.</p>
        </div>
        <div class="engine-summary">
          <span class="meta-pill">Risk probability ${esc(Math.round(Number(engine.probability) * 1000) / 10)}%</span>
          <span class="meta-pill">Suspicious from ${esc(Math.round(Number(thresholds.suspicious) * 1000) / 10)}% · phishing from ${esc(Math.round(Number(thresholds.phishing) * 1000) / 10)}%</span>
        </div>
      </div>
      ${engine.analyst ? `<p class="engine-floor engine-analyst">Analyst verdict: <strong>${esc(engine.analyst.label)}</strong>${engine.analyst.note ? ` · ${esc(engine.analyst.note)}` : ""}. The automatic result was ${esc(engine.automatic?.classification || "unknown")} (${esc(engine.automatic?.risk_score ?? "?")}%).</p>` : ""}
      <div class="engine-rows">${rows}</div>
      ${floors.map((floor) => `<p class="engine-floor">Raised to at least ${esc(floor.minimum)}: ${esc(floor.reason)}</p>`).join("")}
      <p class="content-note">${esc(engine.notes || "")}</p>
    </section>
  `;
}

function buildModelHealthCard(label, value, copy) {
  return `
    <article class="batch-summary-card model-health-card">
      <p class="fact-label">${esc(label)}</p>
      <p class="batch-summary-value">${esc(value)}</p>
      <p class="factor-impact">${esc(copy)}</p>
    </article>
  `;
}

function buildModelProgressNarrative(report, evaluation) {
  const datasetCount = report.dataset_count ?? 1;
  const historyCount = report.history_count ?? 0;
  const split = buildSplitLabel(
    Number(evaluation.train_samples || 0),
    Number(evaluation.test_samples || 0)
  );
  const trainedAt = formatTimestamp(report.trained_at);

  if (report.split_sizes) {
    return `The URL model was last trained on ${trainedAt}. Data is split by domain, so every validation and test URL comes from a site the model never saw. The model, fusion weights and thresholds were chosen on validation; the test split was scored once, at the end. ${historyCount} training run${historyCount === 1 ? "" : "s"} kept for comparison.`;
  }
  return `The current AI model uses ${datasetCount} tracked dataset${datasetCount === 1 ? "" : "s"}, was last trained on ${trainedAt}, and keeps ${historyCount} benchmark snapshot${historyCount === 1 ? "" : "s"} for comparison. The current evaluation split is ${split}.`;
}

function humanizeMethod(method) {
  if (method === "feature_gap_proxy") {
    return "Feature-gap proxy";
  }
  if (method === "fallback_proxy") {
    return "Fallback proxy";
  }
  if (method === "shap") {
    return "SHAP";
  }
  return sentenceCase(method || "Unknown");
}

function buildGoodSignalRows(features) {
  const rows = [];

  if (features.uses_https) {
    rows.push("Uses HTTPS");
  }
  if (!features.is_ip_hostname) {
    rows.push("Hostname is not a raw IP address");
  }
  if (!features.has_suspicious_tld) {
    rows.push("Website ending is not high-risk");
  }
  if (Array.isArray(features.suspicious_keywords) && features.suspicious_keywords.length === 0) {
    rows.push("No suspicious keywords were detected");
  }

  if (!rows.length) {
    return `
      <div class="factor-row">
        <span class="factor-icon factor-warn">!</span>
        <div class="factor-copy">
          <p class="factor-title">No strong positive signs</p>
          <p class="factor-impact">The link did not show clear trust signals that would lower concern on their own.</p>
        </div>
      </div>
    `;
  }

  return rows
    .map(
      (row) => `
        <div class="factor-row">
          <span class="factor-icon factor-good">✓</span>
          <div class="factor-copy">
            <p class="factor-title">${esc(row)}</p>
          </div>
        </div>
      `
    )
    .join("");
}

function buildFactRows(features) {
  const facts = [
    ["Website name", features.hostname || "Unknown"],
    ["Extra subdomains", features.subdomain_count ?? "Unknown"],
    ["Query items", features.query_parameter_count ?? "Unknown"],
    ["Path depth", features.path_depth ?? "Unknown"],
    ["Encoded characters", features.has_encoded_characters ? "Yes" : "No"],
    [
      "Suspicious words",
      Array.isArray(features.suspicious_keywords) && features.suspicious_keywords.length
        ? features.suspicious_keywords.join(", ")
        : "None",
    ],
  ];

  return facts.map(buildFactItem).join("");
}

function buildQuickViewRows(features, contentAnalysis, redirectAnalysis, mlAnalysis) {
  const facts = [
    ["Website name", features.hostname || "Unknown"],
    ["Page check", sentenceCase(contentAnalysis.status || "unknown")],
    ["Destination", sentenceCase(redirectAnalysis.status || "unknown")],
    ["AI risk", formatModelRisk(mlAnalysis)],
  ];

  return facts.map(buildFactItem).join("");
}

function buildContentRows(contentAnalysis) {
  const facts = [
    ["Page title", contentAnalysis.page_title || "Not fetched"],
    ["Login form", booleanLabel(contentAnalysis.login_form_detected)],
    ["Password field", booleanLabel(contentAnalysis.password_field_detected)],
    ["Urgency wording", booleanLabel(contentAnalysis.urgency_language_detected)],
    ["Outside scripts", booleanLabel(contentAnalysis.external_scripts_detected)],
    ["Form count", contentAnalysis.form_count ?? "Not fetched"],
    ["Hidden fields", contentAnalysis.hidden_input_count ?? "Not fetched"],
    ["External form action", booleanLabel(contentAnalysis.form_action_external_detected)],
    ["Brand wording mismatch", booleanLabel(contentAnalysis.brand_impersonation_clues_detected)],
    ["Meta refresh", booleanLabel(contentAnalysis.meta_refresh_detected)],
    [
      "Brand words seen",
      Array.isArray(contentAnalysis.brand_keywords_detected) && contentAnalysis.brand_keywords_detected.length
        ? contentAnalysis.brand_keywords_detected.join(", ")
        : "None",
    ],
    ["External links found", contentAnalysis.external_link_count ?? "Not fetched"],
    ["Embedded frame", booleanLabel(contentAnalysis.iframe_detected)],
  ];

  return facts.map(buildFactItem).join("");
}

function listOrNone(values, limit = 6) {
  const items = Array.isArray(values) ? values.filter(Boolean) : [];
  if (!items.length) {
    return "None";
  }
  return items.length > limit ? `${items.slice(0, limit).join(", ")} +${items.length - limit} more` : items.join(", ");
}

function shortHash(value) {
  return value ? `${String(value).slice(0, 16)}…` : "Not available";
}

function buildWebsiteIntelSection(contentAnalysis) {
  if (contentAnalysis.status !== "fetched" || !Array.isArray(contentAnalysis.forms)) {
    return `<p class="content-note">Website intelligence needs a live page fetch, which was not available for this link.</p>`;
  }
  const findings = Array.isArray(contentAnalysis.script_findings) ? contentAnalysis.script_findings : [];
  const tracking = Array.isArray(contentAnalysis.tracking_ids) ? contentAnalysis.tracking_ids : [];
  const fingerprints = contentAnalysis.fingerprints || {};
  const findingRows = findings.length
    ? findings
        .map(
          (finding) => `
            <div class="factor-item">
              <div class="factor-copy">
                <p class="factor-title">${esc(sentenceCase(String(finding.id).replaceAll("_", " ")))} · ${esc(finding.severity)}</p>
                <p class="factor-impact">${esc(finding.description)}</p>
                <p class="factor-impact"><code>${esc(finding.evidence)}</code></p>
              </div>
            </div>
          `
        )
        .join("")
    : `<p class="content-note">No suspicious script behaviour found in the page source.</p>`;

  const facts = [
    ["Forms", contentAnalysis.forms.length],
    ["Password forms", contentAnalysis.credential_form_count ?? 0],
    ["Forms send data to", listOrNone(contentAnalysis.form_action_hosts)],
    ["Form emails its data", booleanLabel(contentAnalysis.form_to_email)],
    ["Scripts from other sites (excl. common CDNs)", listOrNone(contentAnalysis.uncommon_script_hosts)],
    ["Tracking IDs", listOrNone(tracking.map((item) => `${item.type}: ${item.value}`))],
    ["Page template fingerprint", fingerprints.dom_simhash || "Not available"],
    ["Favicon hash", shortHash(fingerprints.favicon_sha256)],
  ];
  return `
    <p class="section-kicker">Script analysis</p>
    <div class="factor-list">${findingRows}</div>
    <div class="fact-grid">${facts.map(buildFactItem).join("")}</div>
  `;
}

function buildInfrastructureSection(infrastructure) {
  if (!infrastructure.status || infrastructure.status === "not_collected") {
    return `<p class="content-note">Infrastructure checks run during live analysis and were not collected for this link.</p>`;
  }
  const dns = infrastructure.dns || {};
  const registration = infrastructure.registration || {};
  const tls = infrastructure.tls || null;
  const age = registration.age_days;
  const ageLabel =
    typeof age === "number" ? `${age.toLocaleString()} day${age === 1 ? "" : "s"} (${registration.created ? String(registration.created).slice(0, 10) : "unknown date"})` : sentenceCase(registration.status || "unknown");
  const tlsLabel = !tls
    ? "No HTTPS connection"
    : tls.verified === true
      ? "Valid"
      : tls.verified === false
        ? `Failed: ${tls.verification_error || "unknown reason"}`
        : "Could not be checked on this system";
  const facts = [
    ["Domain age", ageLabel],
    ["Registrar", registration.registrar || "Unknown"],
    ["IP addresses", listOrNone((infrastructure.addresses || []).map((item) => item.ip))],
    ["Hosting / DNS providers", listOrNone(infrastructure.providers)],
    ["Name servers", listOrNone(dns.ns, 4)],
    ["Mail servers", dns.null_mx ? "Explicitly none (null MX)" : listOrNone(dns.mx, 4)],
    ["DNS status", dns.rcode || sentenceCase(dns.status || "unknown")],
    ["Certificate", tlsLabel],
    ["Certificate issuer", tls ? tls.issuer || "Unknown" : "—"],
    ["Certificate age", tls && typeof tls.age_days === "number" ? `${tls.age_days} days` : "—"],
    ["Certificate fingerprint", tls ? shortHash(tls.sha256) : "—"],
  ];
  return `<div class="fact-grid">${facts.map(buildFactItem).join("")}</div>`;
}

function buildRedirectRows(redirectAnalysis) {
  const facts = [
    ["Redirect count", redirectAnalysis.redirect_count ?? "Not fetched"],
    ["Final destination", redirectAnalysis.final_url || "Not fetched"],
    ["Final scheme", redirectAnalysis.final_scheme || "Not fetched"],
    ["Status code", redirectAnalysis.status_code ?? "Not fetched"],
    ["Different-site redirect", booleanLabel(redirectAnalysis.cross_domain_redirect_detected)],
    ["Cross-domain hops", redirectAnalysis.cross_domain_hops ?? "Not fetched"],
    ["HTTPS downgraded", booleanLabel(redirectAnalysis.downgrade_to_http_detected)],
    ["Suspicious redirect chain", booleanLabel(redirectAnalysis.suspicious_redirect_chain)],
  ];

  return facts.map(buildFactItem).join("");
}

function buildFactItem([label, value]) {
  return `
    <div class="fact-item">
      <p class="fact-label">${esc(label)}</p>
      <p class="fact-value">${esc(value)}</p>
    </div>
  `;
}

function buildTips(data, features) {
  const tips = [];

  if (data.classification === "safe") {
    tips.push("You can probably open it, but still don't trust a page just because the link looked fine.");
    tips.push("If it asks you to log in or pay, go to the company's site yourself by typing its address.");
  } else if (data.classification === "suspicious") {
    tips.push("Don't log in, pay or download anything from this link.");
    tips.push("If the message claims to be from a company you use, open their website or app yourself instead.");
    tips.push("Not sure? Ask the sender through a different channel, such as a phone call.");
  } else {
    tips.push("Don't open it, and don't enter passwords, card details or personal information.");
    tips.push("If you already entered a password, change it now and turn on two-step sign-in.");
    tips.push("Report the message to your IT or security team, or to the company being imitated.");
  }

  if (features.uses_https === false) {
    tips.push("The connection isn't encrypted (no HTTPS), so anything you type could be read by others.");
  }

  if (data.content_analysis?.brand_impersonation_clues_detected) {
    tips.push("The page mentions a well-known brand, but the address doesn't belong to that brand.");
  }

  return tips.map((tip) => `<li>${esc(tip)}</li>`).join("");
}

function buildFeatureVectorRows(featureVector) {
  if (!featureVector || typeof featureVector !== "object") {
    return '<p class="advanced-detail-row"><span>Feature vector</span><span>Unavailable</span></p>';
  }

  return Object.entries(featureVector)
    .map(
      ([name, value]) => `
        <p class="advanced-detail-row">
          <span>${esc(humanizeFeatureName(name))}</span>
          <span>${esc(value)}</span>
        </p>
      `
    )
    .join("");
}

function humanizeFeatureName(name) {
  return String(name || "")
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function formatModelRisk(mlAnalysis) {
  if (!mlAnalysis || mlAnalysis.status !== "available") {
    return "—";
  }
  return `${mlAnalysis.prediction_probability}%`;
}

function buildBatchRuleSignals(scoreBreakdown) {
  const items = Array.isArray(scoreBreakdown) ? scoreBreakdown.slice(0, 3) : [];
  if (!items.length) {
    return '<p class="factor-impact">No major rule signals were triggered.</p>';
  }

  return items
    .map(
      (item) => `
        <div class="batch-signal-item">
          <span class="risk-pill ${item.points >= 12 ? "status-phishing" : "status-suspicious"}">+${item.points}</span>
          <div>
            <p class="factor-title">${esc(item.title || item.reason)}</p>
            <p class="factor-impact">${esc(item.impact || item.reason)}</p>
          </div>
        </div>
      `
    )
    .join("");
}

function topRuleReason(scoreBreakdown) {
  const items = Array.isArray(scoreBreakdown) ? scoreBreakdown : [];
  if (!items.length) {
    return "No major rule signals";
  }
  return items[0].title || items[0].reason || "No major rule signals";
}

function buildBatchModelSignals(mlAnalysis) {
  if (!mlAnalysis || mlAnalysis.status !== "available") {
    return '<p class="factor-impact">Model output unavailable.</p>';
  }

  const items = Array.isArray(mlAnalysis.top_signals) ? mlAnalysis.top_signals : [];
  if (!items.length) {
    return '<p class="factor-impact">No standout model signals were found.</p>';
  }

  return items
    .map(
      (signal) => `
        <div class="batch-signal-item">
          <span class="risk-pill ${signal.direction === "raises risk" ? "status-suspicious" : "status-safe"}">
            ${signal.direction === "raises risk" ? "Raised" : "Lowered"}
          </span>
          <div>
            <p class="factor-title">${esc(signal.label)}</p>
            <p class="factor-impact">${esc(signal.description)}</p>
            ${buildSignalBar(signal)}
          </div>
        </div>
      `
    )
    .join("");
}

function buildSignalSection(title, signals, emptyCopy) {
  if (!signals.length) {
    return `
      <div class="ml-signal-card">
        <p class="section-kicker">${esc(title)}</p>
        <p class="factor-impact">${emptyCopy}</p>
      </div>
    `;
  }

  return `
    <div class="ml-signal-card">
      <p class="section-kicker">${esc(title)}</p>
      <div class="factor-list">
        ${signals
          .map(
            (signal) => `
              <div class="factor-row">
                <span class="factor-icon ${signal.direction === "raises risk" ? "factor-warn" : "factor-good"}">
                  ${signal.direction === "raises risk" ? "!" : "✓"}
                </span>
                <div class="factor-copy">
                  <div class="factor-title-row">
                    <p class="factor-title">${esc(signal.label)}</p>
                    <span class="tooltip-wrap" tabindex="0">
                      <span class="tooltip-trigger" aria-label="Why this matters">?</span>
                      <span class="tooltip-bubble">${esc(signal.description)}</span>
                    </span>
                  </div>
                  <div class="signal-label-row">
                    <p class="factor-impact">${signal.direction === "raises risk" ? "Raised concern" : "Reduced concern"}</p>
                    <p class="signal-strength">${Math.round(Number(signal.strength_pct || 0))}% strength</p>
                  </div>
                  ${buildSignalBar(signal)}
                </div>
              </div>
            `
          )
          .join("")}
      </div>
    </div>
  `;
}

function buildGlobalFeatureRows(features) {
  const items = Array.isArray(features) ? features : [];
  if (!items.length) {
    return '<p class="factor-impact">No global feature importance summary is available yet.</p>';
  }

  return items
    .map(
      (item) => `
        <div class="factor-row">
          <span class="factor-icon factor-warn">i</span>
          <div class="factor-copy">
            <p class="factor-title">${esc(item.label)}</p>
            <p class="factor-impact">${esc(item.description)}</p>
            ${buildImportanceBar(item)}
          </div>
        </div>
      `
    )
    .join("");
}

function buildCandidateModelRows(models) {
  const items = Array.isArray(models) ? models : [];
  if (!items.length) {
    return '<p class="factor-impact">No candidate model comparison is available.</p>';
  }

  return items
    .map(
      (item) => `
        <div class="candidate-model-row">
          <div>
            <p class="factor-title">${esc(item.model_name)}</p>
            <p class="factor-impact">${
              item.validation_average_precision !== undefined
                ? `Validation AP ${formatMetric(item.validation_average_precision)} · Test AP ${formatMetric(item.test_average_precision)} · Test ROC AUC ${formatMetric(item.test_roc_auc)}${item.deployable ? "" : " · comparison only"}`
                : `F1 ${formatMetric(item.f1_score)} · Precision ${formatMetric(item.precision)} · Recall ${formatMetric(item.recall)}`
            }</p>
          </div>
        </div>
      `
    )
    .join("");
}

function buildDatasetNames(datasetNames) {
  const items = Array.isArray(datasetNames) ? datasetNames : [];
  if (!items.length) {
    return "";
  }

  return `
    <div class="dataset-name-list">
      ${items
        .map(
          (name) => `
            <span class="meta-pill">${esc(name)}</span>
          `
        )
        .join("")}
    </div>
  `;
}

function buildBenchmarkHistory(history) {
  const items = Array.isArray(history) ? history.slice(-3).reverse() : [];
  if (!items.length) {
    return "";
  }

  return `
    <div class="benchmark-history">
      <p class="section-kicker">Recent Benchmarks</p>
      <div class="factor-list">
        ${items
          .map(
            (item) => `
              <div class="candidate-model-row">
                <div>
                  <p class="factor-title">${esc(item.model_name || "Unknown model")} · ${esc(item.model_version || "Unknown version")}</p>
                  <p class="factor-impact">
                    ${formatTimestamp(item.trained_at)} · F1 ${formatMetric(item.evaluation?.f1_score)} · ROC AUC ${formatMetric(item.evaluation?.roc_auc)}
                  </p>
                </div>
              </div>
            `
          )
          .join("")}
      </div>
    </div>
  `;
}

function buildAgreementPanel(mlAnalysis, ruleClassification, ruleRiskScore) {
  const modelClassification = mlAnalysis.predicted_classification || "unknown";
  const agrees = modelClassification === ruleClassification;
  const toneClass = agrees ? "agreement-positive" : "agreement-warning";
  const title = agrees ? "Both checks agree" : "The two checks differ";
  const copy = agrees
    ? `Both checks point to ${sentenceCase(ruleClassification)} for this link.`
    : `The main check says ${sentenceCase(ruleClassification)}, while the AI leans ${sentenceCase(modelClassification)}.`;

  return `
    <div class="agreement-card ${toneClass}">
      <div>
        <p class="fact-label">Agreement check</p>
        <p class="agreement-title">${esc(title)}</p>
        <p class="factor-impact">${esc(copy)}</p>
      </div>
      <div class="agreement-metrics">
        <span class="meta-pill">Main score ${ruleRiskScore}/100</span>
        <span class="meta-pill">AI risk ${mlAnalysis.prediction_probability}%</span>
      </div>
    </div>
  `;
}

function buildSignalBar(signal, options = {}) {
  const width = Math.max(6, Math.min(Number(signal.strength_pct || 0), 100));
  const toneClass = signal.direction === "raises risk" ? "signal-meter-risk" : "signal-meter-safe";
  const compactClass = options.compact ? " signal-meter-compact" : "";
  return `
    <div class="signal-meter signal-meter-split${compactClass} ${signal.direction === "raises risk" ? "signal-meter-right" : "signal-meter-left"}">
      <div class="signal-meter-center"></div>
      <div class="signal-meter-fill ${toneClass}" style="width: ${width}%"></div>
    </div>
  `;
}

function buildImportanceBar(signal) {
  const width = Math.max(6, Math.min(Number(signal.strength_pct || 0), 100));
  return `
    <div class="signal-meter">
      <div class="signal-meter-fill signal-meter-neutral" style="width: ${width}%"></div>
    </div>
  `;
}

function buildEvaluationGrid(evaluation) {
  if (!evaluation || typeof evaluation !== "object" || !Object.keys(evaluation).length) {
    return '<p class="factor-impact">No evaluation summary is available in this interpreter.</p>';
  }

  return `
    <div class="ml-evaluation-grid">
      <div class="fact-item">
        <p class="fact-label">Accuracy</p>
        <p class="fact-value">${formatMetric(evaluation.accuracy)}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Precision</p>
        <p class="fact-value">${formatMetric(evaluation.precision)}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Recall</p>
        <p class="fact-value">${formatMetric(evaluation.recall)}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">F1 Score</p>
        <p class="fact-value">${formatMetric(evaluation.f1_score)}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">ROC AUC</p>
        <p class="fact-value">${formatMetric(evaluation.roc_auc)}</p>
      </div>
      <div class="fact-item">
        <p class="fact-label">Avg Precision</p>
        <p class="fact-value">${formatMetric(evaluation.average_precision)}</p>
      </div>
    </div>
  `;
}

function buildConfusionMatrix(evaluation) {
  const matrix = evaluation && Array.isArray(evaluation.confusion_matrix)
    ? evaluation.confusion_matrix
    : null;

  if (!matrix || matrix.length < 2 || !Array.isArray(matrix[0]) || !Array.isArray(matrix[1])) {
    return '<p class="factor-impact">Confusion matrix unavailable in this interpreter.</p>';
  }

  return `
    <div class="confusion-matrix-card">
      <p class="section-kicker">Confusion Matrix</p>
      <div class="confusion-matrix">
        <div class="matrix-cell matrix-label"></div>
        <div class="matrix-cell matrix-label">Predicted Safe</div>
        <div class="matrix-cell matrix-label">Predicted Risky</div>
        <div class="matrix-cell matrix-label">Actual Safe</div>
        <div class="matrix-cell">${matrix[0][0] ?? 0}</div>
        <div class="matrix-cell">${matrix[0][1] ?? 0}</div>
        <div class="matrix-cell matrix-label">Actual Risky</div>
        <div class="matrix-cell">${matrix[1][0] ?? 0}</div>
        <div class="matrix-cell">${matrix[1][1] ?? 0}</div>
      </div>
    </div>
  `;
}

function formatMetric(value) {
  if (value === undefined || value === null || Number.isNaN(Number(value))) {
    return "Unknown";
  }
  return Number(value).toFixed(4);
}

function buildSplitLabel(trainRows, testRows) {
  const total = trainRows + testRows;
  if (!total) {
    return "Unknown split";
  }

  const trainPct = Math.round((trainRows / total) * 100);
  const testPct = Math.round((testRows / total) * 100);
  return `${trainPct}/${testPct} (${trainRows.toLocaleString()} train, ${testRows.toLocaleString()} test)`;
}

function formatThresholds(thresholds) {
  if (!thresholds || typeof thresholds !== "object") {
    return "Unknown";
  }
  const safe = Number(thresholds.safe);
  const phishing = Number(thresholds.phishing);
  if (Number.isNaN(safe) || Number.isNaN(phishing)) {
    return "Unknown";
  }
  return `${safe.toFixed(2)} / ${phishing.toFixed(2)}`;
}

function bindBatchControls() {
  const filter = document.getElementById("batch-filter");
  const sort = document.getElementById("batch-sort");
  const exportButton = document.getElementById("batch-export-button");

  const more = document.getElementById("batch-show-more");
  if (more) {
    more.addEventListener("click", () => {
      batchShownCount += BATCH_PAGE;
      renderBatchWorkspace();
    });
  }

  if (filter) {
    filter.value = batchFilterValue;
    filter.addEventListener("change", () => {
      batchFilterValue = filter.value;
      batchShownCount = BATCH_PAGE;
      if (currentBatchData && currentBatchData.jobId) {
        loadJobResults();
        return;
      }
      renderBatchWorkspace();
    });
  }

  if (sort) {
    sort.value = batchSortValue;
    sort.addEventListener("change", () => {
      batchSortValue = sort.value;
      batchShownCount = BATCH_PAGE;
      if (currentBatchData && currentBatchData.jobId) {
        loadJobResults();
        return;
      }
      renderBatchWorkspace();
    });
  }

  if (exportButton) {
    exportButton.addEventListener("click", () => {
      if (currentBatchData && currentBatchData.jobId) {
        downloadJobResults("csv");
        return;
      }
      downloadBatchCsv();
    });
  }
  const jsonlButton = document.getElementById("batch-export-jsonl-button");
  if (jsonlButton) {
    jsonlButton.addEventListener("click", () => downloadJobResults("jsonl"));
  }
}

function downloadJobResults(format) {
  if (!currentBatchData || !currentBatchData.jobId) {
    return;
  }
  // The server streams the full result set, so large jobs never need to
  // fit in the browser.
  const link = document.createElement("a");
  link.href = `/api/jobs/${encodeURIComponent(currentBatchData.jobId)}/download?format=${format}`;
  link.download = "";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}

function getFilteredBatchResults() {
  if (!currentBatchData) {
    return [];
  }

  let results = currentBatchData.results.slice();

  if (batchFilterValue === "failed") {
    results = results.filter((item) => !item.classification);
  } else if (batchFilterValue !== "all") {
    results = results.filter((item) => item.classification === batchFilterValue);
  }

  if (currentBatchData.jobId) {
    return results; // filtered and ordered by the server
  }

  results.sort((left, right) => {
    if (batchSortValue === "score_asc") {
      return left.risk_score - right.risk_score;
    }
    if (batchSortValue === "model_desc") {
      return getModelProbability(right.ml_analysis) - getModelProbability(left.ml_analysis);
    }
    if (batchSortValue === "url_asc") {
      return left.url.localeCompare(right.url);
    }
    return right.risk_score - left.risk_score;
  });

  return results;
}

function buildBatchSummaryCards(summary) {
  const job = currentBatchData && currentBatchData.job;
  const notProcessed = job ? Math.max(0, job.total - job.processed) : 0;
  const items = [
    ["Total links", summary.total_urls || 0],
    ["Likely phishing", summary.phishing || 0],
    ["Be careful", summary.suspicious || 0],
    ["Looks safe", summary.safe || 0],
    ...(summary.failed ? [["Could not analyze", summary.failed]] : []),
    ...(notProcessed ? [[job.status === "cancelled" ? "Not analyzed (cancelled)" : "Not analyzed yet", notProcessed]] : []),
  ];

  return items
    .map(
      ([label, value]) => `
        <div class="batch-summary-card">
          <p class="fact-label">${esc(label)}</p>
          <p class="batch-summary-value">${esc(Number(value).toLocaleString())}</p>
        </div>
      `
    )
    .join("");
}

function buildBatchInsights(allResults) {
  const results = allResults.filter((item) => item.risk_score != null);
  if (!results.length) {
    return "";
  }

  const highestRisk = results.reduce(
    (best, item) => (item.risk_score > best.risk_score ? item : best),
    results[0]
  );
  const averageScore =
    results.reduce((total, item) => total + (Number(item.risk_score) || 0), 0) / results.length;
  const topReason = topRepeatedRuleReason(results);

  const insights = [
    ["Riskiest link", `${highestRisk.risk_score}/100`, highestRisk.url],
    ["Average score", `${Math.round(averageScore)}/100`, "Across the links loaded"],
    ["Most common warning sign", topReason, "Across the links loaded"],
  ];

  return insights
    .map(
      ([label, value, detail]) => `
        <div class="batch-insight-card">
          <p class="fact-label">${esc(label)}</p>
          <p class="batch-insight-value">${esc(value)}</p>
          <p class="factor-impact">${esc(detail)}</p>
        </div>
      `
    )
    .join("");
}

function humanBatchFilter(filterValue) {
  if (filterValue === "phishing") {
    return "Likely phishing";
  }
  if (filterValue === "suspicious") {
    return "Be careful";
  }
  if (filterValue === "safe") {
    return "Looks safe";
  }
  return "All results";
}

function topRepeatedRuleReason(results) {
  const counts = new Map();

  results.forEach((item) => {
    const reason = topRuleReason(item.score_breakdown);
    counts.set(reason, (counts.get(reason) || 0) + 1);
  });

  let bestReason = "No major rule signals";
  let bestCount = -1;
  counts.forEach((count, reason) => {
    if (count > bestCount) {
      bestReason = reason;
      bestCount = count;
    }
  });

  return bestReason;
}

function getModelProbability(mlAnalysis) {
  if (!mlAnalysis || mlAnalysis.status !== "available") {
    return -1;
  }
  return Number(mlAnalysis.prediction_probability || 0);
}

function downloadBatchCsv() {
  if (!currentBatchData) {
    return;
  }

  const rows = [
    ["url", "classification", "risk_score", "model_risk", "pattern_matches", "top_rule_reason"],
    ...getFilteredBatchResults().map((item) => [
      item.url,
      item.classification,
      item.risk_score,
      formatModelRisk(item.ml_analysis),
      item.similar_group_size,
      topRuleReason(item.score_breakdown),
    ]),
  ];
  const csv = rows
    .map((row) =>
      row
        .map((value) => `"${String(value).replaceAll('"', '""')}"`)
        .join(",")
    )
    .join("\n");

  const blob = new Blob([csv], { type: "text/csv" });
  const downloadUrl = window.URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = downloadUrl;
  link.download = "nexus-sentinel-batch-results.csv";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(downloadUrl);
}

function downloadSingleResult() {
  if (!currentSingleResult) {
    return;
  }

  const blob = new Blob([JSON.stringify(currentSingleResult, null, 2)], {
    type: "application/json",
  });
  const downloadUrl = window.URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = downloadUrl;
  link.download = "nexus-sentinel-single-result.json";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(downloadUrl);
}

function booleanLabel(value) {
  if (value === true) {
    return "Detected";
  }
  if (value === false) {
    return "Not detected";
  }
  return "Not fetched";
}

function verdictToneClass(classification) {
  if (classification === "phishing") {
    return "verdict-high";
  }
  if (classification === "suspicious") {
    return "verdict-medium";
  }
  return "verdict-safe";
}

function verdictIcon(classification) {
  if (classification === "safe") {
    return "✓";
  }
  return "⚠";
}

function humanVerdictTitle(classification) {
  if (classification === "safe") {
    return "Looks safe";
  }
  if (classification === "suspicious") {
    return "Be careful";
  }
  return "Likely phishing";
}

function statusClass(classification) {
  if (classification === "phishing") {
    return "status-phishing";
  }
  if (classification === "suspicious") {
    return "status-suspicious";
  }
  return "status-safe";
}

function sentenceCase(value) {
  if (!value) {
    return "";
  }
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function formatTimestamp(timestamp) {
  if (!timestamp) {
    return "Time unavailable";
  }

  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) {
    return "Time unavailable";
  }

  return date.toLocaleString();
}

function formatShortDate(value) {
  if (!value) {
    return "Unknown date";
  }

  const date = new Date(value.length <= 10 ? `${value}T00:00:00Z` : value);
  if (Number.isNaN(date.getTime())) {
    return "Unknown date";
  }

  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  }).format(date);
}

function loadThemePreference() {
  const savedTheme = window.localStorage.getItem(THEME_STORAGE_KEY);
  if (savedTheme === "light" || savedTheme === "dark") {
    return savedTheme;
  }

  return window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

function applyTheme(theme) {
  document.body.dataset.theme = theme;
  themeToggleIcon.textContent = theme === "dark" ? "☀" : "☾";
  themeToggle.setAttribute(
    "aria-label",
    theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
  );
  themeToggle.setAttribute(
    "title",
    theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
  );
}

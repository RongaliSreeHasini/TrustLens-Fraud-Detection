/* Interactive URL scanner, Results Dashboard renderer, and SQLite History manager */

document.addEventListener("DOMContentLoaded", () => {
  const { escapeHtml, showToast, formatDate } = window.TrustLens;

  const analyzeForm = document.getElementById("analyzeForm");
  const urlInput = document.getElementById("urlInput");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const urlErrorBanner = document.getElementById("urlErrorBanner");
  const loadingScanner = document.getElementById("loadingScanner");
  const loadingStageText = document.getElementById("loadingStageText");
  const scanStepEls = document.querySelectorAll(".scan-step");

  const resultsSection = document.getElementById("resultsSection");
  const clearResultsBtn = document.getElementById("clearResultsBtn");
  const verdictCard = document.getElementById("verdictCard");
  const gaugeProgress = document.getElementById("gaugeProgress");
  const riskScoreValue = document.getElementById("riskScoreValue");
  const classificationBadge = document.getElementById("classificationBadge");
  const coverageBadge = document.getElementById("coverageBadge");
  const classificationTitle = document.getElementById("classificationTitle");
  const analyzedUrlText = document.getElementById("analyzedUrlText");
  const verdictSummary = document.getElementById("verdictSummary");
  const safetyDisclaimerText = document.getElementById("safetyDisclaimerText");

  const indicatorsGrid = document.getElementById("indicatorsGrid");
  const warningCountBadge = document.getElementById("warningCountBadge");
  const warningSignsList = document.getElementById("warningSignsList");
  const explanationContent = document.getElementById("explanationContent");
  const recommendationsList = document.getElementById("recommendationsList");

  const historyEmptyState = document.getElementById("historyEmptyState");
  const historyTableWrap = document.getElementById("historyTableWrap");
  const historyTableBody = document.getElementById("historyTableBody");
  const refreshHistoryBtn = document.getElementById("refreshHistoryBtn");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");

  let loadingTimer = null;

  const STAGE_MESSAGES = [
    "Validating URL structure, schemes, and brand spoofing rules...",
    "Checking HTTPS availability and live TLS certificate...",
    "Querying RDAP/WHOIS domain age and configured threat feeds...",
    "Computing AI lexical risk score and generating verdict...",
  ];

  function showUrlError(msg) {
    urlErrorBanner.textContent = msg;
    urlErrorBanner.classList.remove("hidden");
  }

  function clearUrlError() {
    urlErrorBanner.textContent = "";
    urlErrorBanner.classList.add("hidden");
  }

  function startLoadingAnimation() {
    let idx = 0;
    loadingScanner.classList.remove("hidden");
    analyzeBtn.disabled = true;

    const updateStage = () => {
      loadingStageText.textContent = STAGE_MESSAGES[idx];
      scanStepEls.forEach((el, stepIdx) => {
        el.classList.toggle("active", stepIdx === idx);
      });
      idx = (idx + 1) % STAGE_MESSAGES.length;
    };

    updateStage();
    loadingTimer = window.setInterval(updateStage, 700);
  }

  function stopLoadingAnimation() {
    if (loadingTimer) {
      window.clearInterval(loadingTimer);
      loadingTimer = null;
    }
    loadingScanner.classList.add("hidden");
    analyzeBtn.disabled = false;
  }

  function statusLabel(status) {
    switch (status) {
      case "verified":
        return "Verified";
      case "warning":
        return "Suspicious";
      case "danger":
        return "High Risk";
      case "unavailable":
      default:
        return "Unavailable";
    }
  }

  function classificationColor(classification) {
    if (classification === "RED") return "#ef4444";
    if (classification === "YELLOW") return "#f59e0b";
    return "#10b981";
  }

  function renderDashboard(data, scrollIntoView = true) {
    resultsSection.classList.remove("hidden");

    const score = Math.max(0, Math.min(100, Number(data.risk_score) || 0));
    const classification = data.classification || "YELLOW";

    verdictCard.classList.remove("theme-GREEN", "theme-YELLOW", "theme-RED");
    verdictCard.classList.add(`theme-${classification}`);

    // Animate SVG circle gauge (circumference = 2 * pi * 66 = 414.69)
    const circumference = 414.69;
    const offset = circumference - (score / 100) * circumference;
    gaugeProgress.style.stroke = classificationColor(classification);
    gaugeProgress.style.strokeDashoffset = String(offset);

    riskScoreValue.textContent = String(score);
    riskScoreValue.style.color = classificationColor(classification);

    classificationBadge.className = `status-pill status-${classification}`;
    classificationBadge.textContent = `${classification} • ${data.classification_badge || ""}`;

    const cov = data.coverage || {};
    coverageBadge.textContent = `${cov.verified_count || 0}/${cov.total_indicators || 7} Verified • ${cov.unavailable_count || 0} Unavailable`;

    classificationTitle.textContent = data.classification_label || "Risk Assessment";
    analyzedUrlText.textContent = data.normalized_url || data.submitted_url || "";
    verdictSummary.textContent = (data.explanation && data.explanation.summary) || "";
    safetyDisclaimerText.textContent = (data.explanation && data.explanation.safety_disclaimer) || "";

    // Security Indicators Cards
    const indicators = Array.isArray(data.security_indicators) ? data.security_indicators : [];
    indicatorsGrid.innerHTML = indicators
      .map(
        (ind) => `
        <article class="glass-card indicator-card">
          <div class="indicator-top">
            <span class="indicator-name">${escapeHtml(ind.name)}</span>
            <span class="status-pill status-${escapeHtml(ind.status)}">${escapeHtml(statusLabel(ind.status))}</span>
          </div>
          <div class="indicator-value">${escapeHtml(ind.value)}</div>
          <p class="indicator-detail">${escapeHtml(ind.detail)}</p>
          <div class="indicator-source">Source: ${escapeHtml(ind.source)}</div>
        </article>
      `
      )
      .join("");

    // Warning Signs
    const warnings = Array.isArray(data.warning_signs) ? data.warning_signs : [];
    warningCountBadge.textContent = String(warnings.length);

    if (warnings.length === 0) {
      warningSignsList.innerHTML = `
        <div class="no-warnings-box">
          No explicit heuristic, TLS, or threat-feed warning signs were triggered during this scan.
          Keep in mind that unavailable checks or novel phishing pages may still pose risk.
        </div>
      `;
    } else {
      warningSignsList.innerHTML = warnings
        .map((w) => {
          const pillClass =
            w.severity === "high"
              ? "status-danger"
              : w.severity === "medium"
              ? "status-warning"
              : "status-unavailable";
          return `
            <div class="warning-item">
              <div class="warning-item-top">
                <span class="warning-item-title">${escapeHtml(w.title)}</span>
                <span class="status-pill ${pillClass}">${escapeHtml(w.severity.toUpperCase())} (+${escapeHtml(w.points)})</span>
              </div>
              <p>${escapeHtml(w.detail)}</p>
            </div>
          `;
        })
        .join("");
    }

    // Explanation & Score Breakdown
    const exp = data.explanation || {};
    const breakdown = exp.score_breakdown || {};
    explanationContent.innerHTML = `
      <p>${escapeHtml(exp.coverage_note || "")}</p>
      <div class="score-breakdown">
        <div class="breakdown-pill">
          <span>Rule &amp; Network</span>
          <strong>+${escapeHtml(breakdown.heuristic_and_network_points ?? 0)}</strong>
        </div>
        <div class="breakdown-pill">
          <span>AI Lexical Signal</span>
          <strong>+${escapeHtml(breakdown.ml_lexical_points ?? 0)}</strong>
        </div>
        <div class="breakdown-pill">
          <span>Final Risk Score</span>
          <strong>${escapeHtml(breakdown.final_risk_score ?? score)} / 100</strong>
        </div>
      </div>
    `;

    // Recommendations
    const recs = Array.isArray(data.recommendations) ? data.recommendations : [];
    recommendationsList.innerHTML = recs
      .map((rec) => `<li>${escapeHtml(rec)}</li>`)
      .join("");

    if (scrollIntoView) {
      resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  async function loadHistory() {
    try {
      const resp = await fetch("/api/history");
      if (!resp.ok) throw new Error("Failed to fetch history");
      const data = await resp.json();
      const items = Array.isArray(data.items) ? data.items : [];

      if (items.length === 0) {
        historyEmptyState.classList.remove("hidden");
        historyTableWrap.classList.add("hidden");
        historyTableBody.innerHTML = "";
        return;
      }

      historyEmptyState.classList.add("hidden");
      historyTableWrap.classList.remove("hidden");

      historyTableBody.innerHTML = items
        .map(
          (item) => `
          <tr data-id="${escapeHtml(item.id)}">
            <td class="history-url-cell" title="${escapeHtml(item.normalized_url)}">
              ${escapeHtml(item.normalized_url)}
            </td>
            <td>
              <span class="status-pill status-${escapeHtml(item.classification)}">
                ${escapeHtml(item.classification)} • ${escapeHtml(item.classification_label)}
              </span>
            </td>
            <td><strong>${escapeHtml(item.risk_score)}</strong> / 100</td>
            <td>${escapeHtml(formatDate(item.created_at))}</td>
            <td class="text-right">
              <div class="history-row-actions">
                <button type="button" class="btn btn-ghost btn-sm btn-view-history" data-id="${escapeHtml(item.id)}">
                  View
                </button>
                <button type="button" class="btn btn-danger-outline btn-sm btn-delete-history" data-id="${escapeHtml(item.id)}">
                  Remove
                </button>
              </div>
            </td>
          </tr>
        `
        )
        .join("");
    } catch (err) {
      showToast("Unable to load analysis history.");
    }
  }

  async function runAnalysis(rawUrl) {
    clearUrlError();
    const trimmed = rawUrl.trim();
    if (!trimmed) {
      showUrlError("Please enter a website URL before clicking Analyze Website.");
      urlInput.focus();
      return;
    }

    startLoadingAnimation();
    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: trimmed }),
      });
      const data = await resp.json();

      if (!resp.ok) {
        showUrlError(data.error || "Invalid URL or analysis failed.");
        return;
      }

      renderDashboard(data, true);
      await loadHistory();
      showToast(`Analysis complete: ${data.classification} (${data.risk_score}/100)`);
    } catch (err) {
      showUrlError("Network error communicating with TRUSTLENS backend. Please ensure Flask is running.");
    } finally {
      stopLoadingAnimation();
    }
  }

  if (analyzeForm) {
    analyzeForm.addEventListener("submit", (event) => {
      event.preventDefault();
      runAnalysis(urlInput.value);
    });
  }

  document.querySelectorAll(".sample-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const sampleUrl = chip.getAttribute("data-url") || "";
      urlInput.value = sampleUrl;
      clearUrlError();
      runAnalysis(sampleUrl);
    });
  });

  if (clearResultsBtn) {
    clearResultsBtn.addEventListener("click", () => {
      resultsSection.classList.add("hidden");
    });
  }

  if (refreshHistoryBtn) {
    refreshHistoryBtn.addEventListener("click", () => {
      loadHistory();
      showToast("Analysis history refreshed.");
    });
  }

  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener("click", async () => {
      try {
        const resp = await fetch("/api/history", { method: "DELETE" });
        if (!resp.ok) throw new Error("Clear failed");
        await loadHistory();
        showToast("All analysis history entries removed.");
      } catch (err) {
        showToast("Failed to clear history.");
      }
    });
  }

  if (historyTableBody) {
    historyTableBody.addEventListener("click", async (event) => {
      const target = event.target;
      if (!(target instanceof HTMLElement)) return;

      const viewBtn = target.closest(".btn-view-history");
      if (viewBtn) {
        const id = viewBtn.getAttribute("data-id");
        try {
          const resp = await fetch(`/api/history/${id}`);
          if (!resp.ok) throw new Error("Not found");
          const data = await resp.json();
          urlInput.value = data.submitted_url || data.normalized_url || "";
          renderDashboard(data, true);
        } catch (err) {
          showToast("Could not load saved report.");
        }
        return;
      }

      const deleteBtn = target.closest(".btn-delete-history");
      if (deleteBtn) {
        const id = deleteBtn.getAttribute("data-id");
        try {
          const resp = await fetch(`/api/history/${id}`, { method: "DELETE" });
          if (!resp.ok) throw new Error("Delete failed");
          await loadHistory();
          showToast("History entry removed.");
        } catch (err) {
          showToast("Could not delete history entry.");
        }
      }
    });
  }

  loadHistory();
});

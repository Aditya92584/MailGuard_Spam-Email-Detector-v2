/**
 * MailGuard — Frontend Integration Controller
 * Targets FastAPI endpoints: GET /health and POST /predict.
 */

(function () {
  "use strict";

  const API_BASE_URL = window.location.origin;
  const MAX_EMAIL_LENGTH = 50000;

  // DOM Elements
  const navStatusBtn = document.getElementById("nav-status-btn");
  const navStatusText = document.getElementById("nav-status-text");
  const aboutApiUrl = document.getElementById("about-api-url");
  const heroAnalyzeBtn = document.getElementById("hero-analyze-btn");
  const analyzerSection = document.getElementById("analyzer");

  const emailInput = document.getElementById("email-input");
  const charCounter = document.getElementById("char-counter");
  const inputErrorMsg = document.getElementById("input-error-msg");
  const analyzeBtn = document.getElementById("analyze-btn");
  const analyzeIcon = document.getElementById("analyze-icon");
  const analyzeSpinner = document.getElementById("analyze-spinner");
  const analyzeBtnText = document.getElementById("analyze-btn-text");
  const pasteBtn = document.getElementById("paste-btn");
  const clearBtn = document.getElementById("clear-btn");
  const copyReportBtn = document.getElementById("copy-report-btn");
  const scanningIndicator = document.getElementById("scanning-indicator");

  const resultsEmpty = document.getElementById("results-empty");
  const resultsError = document.getElementById("results-error");
  const errorStateTitle = document.getElementById("error-state-title");
  const errorStateMessage = document.getElementById("error-state-message");
  const resultsPopulated = document.getElementById("results-populated");

  const decisionBanner = document.getElementById("decision-banner");
  const decisionIconUse = document.querySelector("#decision-icon use");
  const finalDecisionText = document.getElementById("final-decision-text");
  const reviewStatusText = document.getElementById("review-status-text");
  const confidenceValue = document.getElementById("confidence-value");
  const threatScoreValue = document.getElementById("threat-score-value");
  const modelPredictedClass = document.getElementById("model-predicted-class");
  const decisionExplanation = document.getElementById("decision-explanation");

  const probHamPct = document.getElementById("prob-ham-pct");
  const probSpamPct = document.getElementById("prob-spam-pct");
  const probPhishPct = document.getElementById("prob-phishing-pct");
  const probHamFill = document.getElementById("prob-ham-fill");
  const probSpamFill = document.getElementById("prob-spam-fill");
  const probPhishFill = document.getElementById("prob-phishing-fill");
  const probHamWrap = document.getElementById("prob-ham-bar-wrap");
  const probSpamWrap = document.getElementById("prob-spam-bar-wrap");
  const probPhishWrap = document.getElementById("prob-phishing-bar-wrap");

  const sigTextLength = document.getElementById("sig-text-length");
  const sigUppercaseRatio = document.getElementById("sig-uppercase-ratio");
  const sigExclamationCount = document.getElementById("sig-exclamation-count");
  const sigUrlCount = document.getElementById("sig-url-count");
  const sigDigitCount = document.getElementById("sig-digit-count");
  
 const primaryNav = document.getElementById("primary-nav");
  const navToggleBtn = document.getElementById("nav-toggle-btn");

  function setMobileMenuOpen(isOpen) {
    if (!primaryNav || !navToggleBtn) return;
    primaryNav.classList.toggle("is-open", isOpen);
    navToggleBtn.classList.toggle("is-open", isOpen);
    navToggleBtn.setAttribute("aria-expanded", String(isOpen));
  }

  if (navToggleBtn) {
    navToggleBtn.addEventListener("click", function (event) {
      event.stopPropagation();
      const willOpen = !primaryNav.classList.contains("is-open");
      setMobileMenuOpen(willOpen);
    });
  }

  document.addEventListener("click", function (event) {
    if (
      primaryNav &&
      navToggleBtn &&
      primaryNav.classList.contains("is-open") &&
      !primaryNav.contains(event.target) &&
      !navToggleBtn.contains(event.target)
    ) {
      setMobileMenuOpen(false);
    }
  });

  let isRequestInFlight = false;
  let lastPredictionData = null;
  let copyFeedbackTimer = null;

  function setNavStatus(state, text) {
    navStatusBtn.classList.remove(
      "is-checking",
      "is-connected",
      "is-models-missing",
      "is-disconnected"
    );
    navStatusBtn.classList.add(state);
    navStatusText.textContent = text;
  }

  function updateCharCounter() {
    const len = emailInput.value.length;
    charCounter.textContent =
      len.toLocaleString() + " / " + MAX_EMAIL_LENGTH.toLocaleString() + " characters";
  }

  function showInputError(msg) {
    if (!msg) {
      inputErrorMsg.hidden = true;
      inputErrorMsg.textContent = "";
      return;
    }
    inputErrorMsg.textContent = msg;
    inputErrorMsg.hidden = false;
  }

  function setLoading(loading) {
    isRequestInFlight = loading;
    analyzeBtn.disabled = loading;
    if (pasteBtn) pasteBtn.disabled = loading;
    analyzeIcon.hidden = loading;
    analyzeSpinner.hidden = !loading;
    scanningIndicator.hidden = !loading;
    analyzeBtnText.textContent = loading ? "Scanning..." : "Analyze Email";
  }

  function resetCopyButton() {
    if (!copyReportBtn) return;
    if (copyFeedbackTimer) {
      clearTimeout(copyFeedbackTimer);
      copyFeedbackTimer = null;
    }
    copyReportBtn.textContent = "Copy Report";
    copyReportBtn.classList.remove("btn-copied");
  }

  function showEmptyState() {
    lastPredictionData = null;
    resultsEmpty.hidden = false;
    resultsError.hidden = true;
    resultsPopulated.hidden = true;
    if (copyReportBtn) {
      copyReportBtn.hidden = true;
      resetCopyButton();
    }
  }

  function showErrorState(title, message) {
    lastPredictionData = null;
    resultsEmpty.hidden = true;
    resultsPopulated.hidden = true;
    resultsError.hidden = false;
    errorStateTitle.textContent = title;
    errorStateMessage.textContent = message;
    if (copyReportBtn) {
      copyReportBtn.hidden = true;
      resetCopyButton();
    }
  }

  function scrollToAnalyzer(focusInput) {
    analyzerSection.scrollIntoView({ behavior: "smooth", block: "start" });
    if (focusInput) {
      setTimeout(function () {
        emailInput.focus({ preventScroll: true });
      }, 320);
    }
  }

  function getDecisionVisual(data) {
    const decision = String(data.final_decision || "").toLowerCase();
    const pred = String(data.prediction || "").toLowerCase();

    if (decision.includes("phishing") || pred === "phishing") {
      return { tone: "tone-phishing", icon: "#icon-phishing" };
    }
    if (decision.includes("spam") || pred === "spam") {
      return { tone: "tone-spam", icon: "#icon-spam" };
    }
    if (Boolean(data.needs_review) || decision.includes("review") || decision.includes("check")) {
      return { tone: "tone-review", icon: "#icon-warning" };
    }
    return { tone: "tone-ham", icon: "#icon-safe" };
  }

  function toPercent(value) {
    const num = Number(value);
    if (!Number.isFinite(num)) return 0;
    const pct = num <= 1 ? num * 100 : num;
    return Math.max(0, Math.min(100, pct));
  }

  async function checkBackendHealth() {
    setNavStatus("is-checking", "Checking Backend...");
    try {
      const response = await fetch(API_BASE_URL + "/api/status", { cache: "no-store" });
      if (!response.ok) {
        setNavStatus("is-disconnected", "Backend Disconnected");
        return;
      }
      const data = await response.json();
      if (data.status === "ok" && Array.isArray(data.classes) && data.classes.length > 0) {
        setNavStatus("is-connected", "Backend Connected");
      } else {
        setNavStatus("is-models-missing", "Models Not Loaded");
      }
    } catch (_err) {
      setNavStatus("is-disconnected", "Backend Disconnected");
    }
  }

  function renderPrediction(data) {
    lastPredictionData = data;
    resultsEmpty.hidden = true;
    resultsError.hidden = true;
    resultsPopulated.hidden = false;

    if (copyReportBtn) {
      copyReportBtn.hidden = false;
      resetCopyButton();
    }

    const visual = getDecisionVisual(data);
    decisionBanner.className = "decision-card " + visual.tone;
    decisionIconUse.setAttribute("href", visual.icon);

    finalDecisionText.textContent =
      data.final_decision || String(data.prediction || "UNKNOWN").toUpperCase();
    reviewStatusText.textContent = data.needs_review
      ? "Review Required: Yes"
      : "Review Required: No";

    confidenceValue.textContent = Number(data.confidence ?? 0).toFixed(2) + "%";
    threatScoreValue.textContent = Number(data.threat_score ?? 0).toFixed(2) + "%";
    modelPredictedClass.textContent = String(data.prediction || "—").toUpperCase();
    decisionExplanation.textContent = data.explanation || "";

    const probs = data.probabilities || {};
    const hamVal = toPercent(probs.ham);
    const spamVal = toPercent(probs.spam);
    const phishVal = toPercent(probs.phishing);

    probHamPct.textContent = hamVal.toFixed(2) + "%";
    probSpamPct.textContent = spamVal.toFixed(2) + "%";
    probPhishPct.textContent = phishVal.toFixed(2) + "%";

    probHamWrap.setAttribute("aria-valuenow", String(hamVal));
    probSpamWrap.setAttribute("aria-valuenow", String(spamVal));
    probPhishWrap.setAttribute("aria-valuenow", String(phishVal));

    probHamFill.style.width = "0%";
    probSpamFill.style.width = "0%";
    probPhishFill.style.width = "0%";

    requestAnimationFrame(function () {
      probHamFill.style.width = hamVal + "%";
      probSpamFill.style.width = spamVal + "%";
      probPhishFill.style.width = phishVal + "%";
    });

    const sig = data.signals || {};
    sigTextLength.textContent = Number(sig.text_length ?? 0).toLocaleString();
    sigUppercaseRatio.textContent = Number(sig.uppercase_pct ?? 0).toFixed(1) + "%";
    sigExclamationCount.textContent = Number(sig.exclamation_count ?? 0).toLocaleString();
    sigUrlCount.textContent = Number(sig.url_count ?? 0).toLocaleString();
    sigDigitCount.textContent = Number(sig.digit_count ?? 0).toLocaleString();
  }

  function buildSummaryReport(data) {
    const probs = data.probabilities || {};
    const sig = data.signals || {};
    return [
      "MailGuard — Threat Analysis Report",
      "----------------------------------------",
      "Final Decision: " + (data.final_decision || "N/A"),
      "Model Prediction: " + String(data.prediction || "N/A").toUpperCase(),
      "Confidence: " + Number(data.confidence ?? 0).toFixed(2) + "%",
      "Threat Score: " + Number(data.threat_score ?? 0).toFixed(2) + "%",
      "Review Required: " + (data.needs_review ? "Yes" : "No"),
      "",
      "Class Probabilities:",
      "- HAM: " + toPercent(probs.ham).toFixed(2) + "%",
      "- SPAM: " + toPercent(probs.spam).toFixed(2) + "%",
      "- PHISHING: " + toPercent(probs.phishing).toFixed(2) + "%",
      "",
      "Signal Analysis:",
      "- Text Length: " + Number(sig.text_length ?? 0),
      "- Uppercase Ratio: " + Number(sig.uppercase_pct ?? 0).toFixed(1) + "%",
      "- Exclamation Count: " + Number(sig.exclamation_count ?? 0),
      "- URL Count: " + Number(sig.url_count ?? 0),
      "- Digit Count: " + Number(sig.digit_count ?? 0),
      "",
      "Security Explanation:",
      data.explanation || "N/A",
    ].join("\n");
  }

  async function pasteFromClipboard() {
    showInputError("");
    if (!navigator.clipboard || !navigator.clipboard.readText) {
      showInputError("Clipboard access is not supported in this browser. Press Ctrl+V inside the box.");
      emailInput.focus();
      return;
    }

    try {
      const clipText = await navigator.clipboard.readText();
      if (!clipText || !clipText.trim()) {
        showInputError("Clipboard is empty. Copy an email first, then click Paste.");
        emailInput.focus();
        return;
      }

      emailInput.value = clipText.slice(0, MAX_EMAIL_LENGTH);
      updateCharCounter();
      emailInput.focus();

      if (clipText.length > MAX_EMAIL_LENGTH) {
        showInputError("Pasted text was trimmed to the 50,000-character limit.");
      }
    } catch (_err) {
      showInputError("Clipboard permission blocked. Allow clipboard access or press Ctrl+V.");
      emailInput.focus();
    }
  }

  async function copySummaryReport() {
    if (!lastPredictionData || !copyReportBtn) return;
    const reportText = buildSummaryReport(lastPredictionData);

    try {
      await navigator.clipboard.writeText(reportText);
      copyReportBtn.textContent = "Copied!";
      copyReportBtn.classList.add("btn-copied");
      if (copyFeedbackTimer) clearTimeout(copyFeedbackTimer);
      copyFeedbackTimer = setTimeout(resetCopyButton, 2000);
    } catch (_err) {
      showInputError("Unable to copy report automatically. Check browser clipboard permissions.");
    }
  }

  async function analyzeEmail() {
    if (isRequestInFlight) return;
    showInputError("");

    const emailText = emailInput.value;
    if (!emailText.trim()) {
      showInputError("Please enter email text before analyzing.");
      emailInput.focus();
      return;
    }

    if (emailText.length > MAX_EMAIL_LENGTH) {
      showInputError("Email text exceeds the 50,000-character limit.");
      return;
    }

    setLoading(true);

    try {
      const response = await fetch(API_BASE_URL + "/predict", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ text: emailText }),
      });

      const body = await response.json().catch(function () {
        return {};
      });

      if (!response.ok) {
        if (response.status === 503) {
          setNavStatus("is-models-missing", "Models Not Loaded");
          showErrorState(
            "ML Models Not Loaded",
            typeof body.detail === "string"
              ? body.detail
              : "Model artifacts are not loaded in artifacts/."
          );
          return;
        }
        const detail =
          typeof body.detail === "string"
            ? body.detail
            : "Prediction failed with status " + response.status + ".";
        showErrorState("Prediction Error", detail);
        return;
      }

      setNavStatus("is-connected", "Backend Connected");
      renderPrediction(body);
    } catch (_err) {
      setNavStatus("is-disconnected", "Backend Disconnected");
      showErrorState(
        "Backend Disconnected",
        "Could not reach FastAPI backend at " + API_BASE_URL + "."
      );
    } finally {
      setLoading(false);
    }
  }

  // Navigation & scroll actions
  heroAnalyzeBtn.addEventListener("click", function () {
    scrollToAnalyzer(true);
  });

  document.querySelectorAll("[data-scroll-analyzer='true']").forEach(function (card) {
    card.addEventListener("click", function () {
      scrollToAnalyzer(true);
    });
  });

  emailInput.addEventListener("input", function () {
    updateCharCounter();
    if (emailInput.value.trim()) {
      showInputError("");
    }
  });

  analyzeBtn.addEventListener("click", analyzeEmail);

  if (pasteBtn) {
    pasteBtn.addEventListener("click", pasteFromClipboard);
  }

  if (copyReportBtn) {
    copyReportBtn.addEventListener("click", copySummaryReport);
  }

  clearBtn.addEventListener("click", function () {
    emailInput.value = "";
    updateCharCounter();
    showInputError("");
    showEmptyState();
    emailInput.focus();
  });

  navStatusBtn.addEventListener("click", checkBackendHealth);

  document.querySelectorAll(".nav-link").forEach(function (link) {
    link.addEventListener("click", function () {
      document.querySelectorAll(".nav-link").forEach(function (el) {
        el.classList.remove("active");
      });
      link.classList.add("active");
    });
  });

  // Init
  if (aboutApiUrl) {
    aboutApiUrl.textContent = API_BASE_URL;
  }
  updateCharCounter();
  checkBackendHealth();
})();

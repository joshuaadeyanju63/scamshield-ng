// =========================
// ScamShield NG — Engine
// =========================

function normalize(text) {
  return (text || "").toLowerCase().replace(/\s+/g, " ").trim();
}

function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}

function addFactor(factors, label, points) {
  factors.push({ label, points });
}

function sumPoints(factors) {
  return factors.reduce((acc, f) => acc + f.points, 0);
}

const KEYWORD_RULES = [
  {
    key: "urgency",
    label: "Urgency language detected",
    points: 15,
    patterns: [
      "urgent", "immediately", "act now", "asap", "last warning",
      "limited time", "final notice", "in 10 minutes", "in 5 minutes"
    ],
  },
  {
    key: "threat",
    label: "Threat / fear language detected",
    points: 20,
    patterns: [
      "account blocked", "account will be blocked", "account suspended",
      "legal action", "reported to police", "your line will be barred"
    ],
  },
  {
    key: "otp",
    label: "OTP / verification code request detected",
    points: 25,
    patterns: [
      "otp", "one time password", "verification code", "confirm code",
      "send code", "share code", "provide code"
    ],
  },
  {
    key: "money_request",
    label: "Money / payment request detected",
    points: 20,
    patterns: [
      "send money", "transfer", "payment required", "pay now",
      "make payment", "pay a fee", "account number", "bank details",
      "deposit", "charges apply"
    ],
  },
  {
    key: "investment_promise",
    label: "Investment / reward promise detected",
    points: 25,
    patterns: [
      "double your money", "guaranteed returns", "risk free", "earn daily",
      "instant profit", "investment opportunity", "click to claim",
      "you have won", "claim reward"
    ],
  },
  {
    key: "loan_scam",
    label: "Loan scam indicators detected",
    points: 20,
    patterns: ["instant loan", "no bvn", "no collateral", "loan approved", "quick loan", "get loan now"],
  },
];

function detectUrls(rawText) {
  const urlRegex =
    /((https?:\/\/)?(www\.)?[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(\/[^\s]*)?)/gi;
  const matches = rawText.match(urlRegex) || [];
  return [...new Set(matches.map((u) => u.trim()))];
}

function isSuspiciousUrl(url) {
  const u = url.toLowerCase();
  const shorteners = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rebrand.ly", "is.gd", "rb.gy"];
  if (shorteners.some((s) => u.includes(s))) return { suspicious: true, reason: "URL shortener detected" };
  if (u.startsWith("http://")) return { suspicious: true, reason: "Non-secure http link detected" };

  const digitCount = (u.match(/\d/g) || []).length;
  if (digitCount >= 6) return { suspicious: true, reason: "Unusual number-heavy link detected" };

  const riskyTlds = [".xyz", ".top", ".info", ".click", ".icu", ".site", ".live", ".online"];
  if (riskyTlds.some((tld) => u.includes(tld))) return { suspicious: true, reason: "Risky domain extension detected" };

  if (u.length >= 60) return { suspicious: true, reason: "Overly long link detected" };

  return { suspicious: false, reason: "" };
}

function hasExcessiveCaps(originalText) {
  const caps = originalText.match(/[A-Z]/g) || [];
  const allLetters = originalText.match(/[A-Za-z]/g) || [];
  if (allLetters.length < 20) return false;
  return (caps.length / allLetters.length) >= 0.4;
}

function hasManyExclamations(originalText) {
  return (originalText.match(/!/g) || []).length >= 3;
}

function hasMoneySymbols(text) {
  return /[₦$£€]/.test(text);
}

function applyCompoundBonuses(flags, factors) {
  if (flags.urgency && flags.money_request) addFactor(factors, "Compound risk: urgency + money request", 10);
  if (flags.suspicious_link && flags.otp) addFactor(factors, "Compound risk: suspicious link + OTP request", 15);
  if (flags.threat && flags.suspicious_link) addFactor(factors, "Compound risk: threat + suspicious link", 10);
  if (flags.investment_promise && flags.money_request) addFactor(factors, "Compound risk: investment promise + money request", 10);
}

function analyzeScamText(inputText) {
  const original = inputText || "";
  const text = normalize(original);

  const factors = [];
  const flags = {
    urgency: false,
    threat: false,
    otp: false,
    money_request: false,
    investment_promise: false,
    loan_scam: false,
    suspicious_link: false,
  };

  // Keyword detection
  for (const rule of KEYWORD_RULES) {
    const hit = rule.patterns.some((p) => text.includes(p));
    if (hit) {
      addFactor(factors, rule.label, rule.points);
      flags[rule.key] = true;
    }
  }

  // Link pattern detection
  const urls = detectUrls(original);
  if (urls.length > 0) {
    let suspiciousCount = 0;
    const reasons = new Set();

    for (const url of urls) {
      const res = isSuspiciousUrl(url);
      if (res.suspicious) {
        suspiciousCount += 1;
        reasons.add(res.reason);
      }
    }

    if (suspiciousCount > 0) {
      flags.suspicious_link = true;
      addFactor(factors, "Suspicious link pattern detected", 30);
      if (suspiciousCount >= 2) addFactor(factors, "Multiple suspicious links detected", 10);
      for (const r of reasons) addFactor(factors, `Link detail: ${r}`, 0);
    }
  }

  // Other patterns
  if (hasExcessiveCaps(original)) addFactor(factors, "Excessive capital letters detected", 10);
  if (hasManyExclamations(original)) addFactor(factors, "Too many exclamation marks detected", 10);
  if (hasMoneySymbols(original) && (flags.investment_promise || flags.money_request)) {
    addFactor(factors, "Money symbols combined with promise/request", 15);
  }

  // Compound bonuses
  applyCompoundBonuses(flags, factors);

  const rawScore = sumPoints(factors);
  const score = clamp(rawScore, 0, 100);

  let level = "Safe";
  let badgeClass = "safe";
  if (score >= 76) { level = "Extremely Dangerous"; badgeClass = "extreme"; }
  else if (score >= 46) { level = "High Risk"; badgeClass = "danger"; }
  else if (score >= 21) { level = "Suspicious"; badgeClass = "warn"; }

  return { score, level, badgeClass, factors, urls };
}

// =========================
// UI Hookup — Scam Checker
// =========================

const scamInput = document.getElementById("scamInput");
const analyzeBtn = document.getElementById("analyzeBtn");
const clearBtn = document.getElementById("clearBtn");
const exportBtn = document.getElementById("exportBtn");
const reportBtn = document.getElementById("reportBtn");

const reportsBox = document.getElementById("reportsBox");
const clearReportsBtn = document.getElementById("clearReportsBtn");

const results = document.getElementById("results");
const riskBadge = document.getElementById("riskBadge");
const riskScore = document.getElementById("riskScore");
const factorList = document.getElementById("factorList");
const actionList = document.getElementById("actionList");
const urlNote = document.getElementById("urlNote");

let lastAnalysis = null;

// =========================
// LocalStorage - Report System
// =========================

const REPORTS_KEY = "scamshield_reports_v1";

function loadReports() {
  try {
    return JSON.parse(localStorage.getItem(REPORTS_KEY) || "[]");
  } catch {
    return [];
  }
}

function saveReports(reports) {
  localStorage.setItem(REPORTS_KEY, JSON.stringify(reports));
}

function formatDate(iso) {
  const d = new Date(iso);
  return d.toLocaleString();
}

function renderReports() {
  const reports = loadReports().slice(0, 5);

  reportsBox.innerHTML = "";

  if (reports.length === 0) {
    reportsBox.innerHTML = `<div class="small muted">No reports yet.</div>`;
    return;
  }

  reports.forEach((r) => {
    const div = document.createElement("div");
    div.className = "report-item";

    const top = document.createElement("div");
    top.className = "report-top";

    const badge = document.createElement("span");
    badge.className = `report-mini-badge ${r.badgeClass}`;
    badge.textContent = `${r.level} • ${r.score}%`;

    const meta = document.createElement("div");
    meta.className = "report-meta";
    meta.textContent = formatDate(r.reportedAt);

    top.appendChild(badge);
    top.appendChild(meta);

    const text = document.createElement("div");
    text.className = "report-text";
    text.textContent = r.input.length > 180 ? (r.input.slice(0, 180) + "…") : r.input;

    div.appendChild(top);
    div.appendChild(text);

    reportsBox.appendChild(div);
  });
}

// =========================
// Helpers for UI rendering
// =========================

function renderList(ul, items) {
  ul.innerHTML = "";
  items.forEach((t) => {
    const li = document.createElement("li");
    li.textContent = t;
    ul.appendChild(li);
  });
}

function renderFactors(ul, factors) {
  ul.innerHTML = "";
  if (!factors.length) {
    const li = document.createElement("li");
    li.textContent = "No scam indicators detected.";
    ul.appendChild(li);
    return;
  }
  factors.forEach((f) => {
    const li = document.createElement("li");
    li.textContent = `${f.label}${f.points ? ` (+${f.points}%)` : ""}`;
    ul.appendChild(li);
  });
}

function getActions(score) {
  return (score <= 20)
    ? [
        "No major scam indicators detected. Still stay cautious online.",
        "Avoid sharing personal information with unknown contacts."
      ]
    : [
        "Do NOT click suspicious links or download unknown files.",
        "Do NOT share OTP, PIN, or verification codes with anyone.",
        "Verify through official channels (bank app/official website).",
        "Block and report the sender if it looks fraudulent."
      ];
}

// Example chips (optional)
document.querySelectorAll("[data-example]").forEach((btn) => {
  btn.addEventListener("click", () => {
    scamInput.value = btn.getAttribute("data-example");
    scamInput.focus();
    results.hidden = true;
    exportBtn.disabled = true;
    reportBtn.disabled = true;
    lastAnalysis = null;
  });
});

analyzeBtn.addEventListener("click", () => {
  const text = scamInput.value.trim();

  if (!text) {
    results.hidden = false;
    riskBadge.textContent = "Safe";
    riskBadge.className = "badge safe";
    riskScore.textContent = "0%";
    renderList(actionList, ["Paste a message or link above, then click Analyze."]);
    renderFactors(factorList, []);
    urlNote.textContent = "";

    exportBtn.disabled = true;
    reportBtn.disabled = true;
    lastAnalysis = null;
    return;
  }

  const r = analyzeScamText(text);
  const actions = getActions(r.score);

  results.hidden = false;
  riskBadge.textContent = r.level;
  riskBadge.className = `badge ${r.badgeClass}`;
  riskScore.textContent = `${r.score}%`;

  renderFactors(factorList, r.factors);
  renderList(actionList, actions);

  urlNote.textContent = (r.urls.length > 0) ? `Links detected: ${r.urls.join(" | ")}` : "";

  lastAnalysis = {
    input: text,
    analyzedAt: new Date().toISOString(),
    ...r,
    actions
  };

  exportBtn.disabled = false;
  reportBtn.disabled = false;
});

clearBtn.addEventListener("click", () => {
  scamInput.value = "";
  results.hidden = true;
  exportBtn.disabled = true;
  reportBtn.disabled = true;
  lastAnalysis = null;
});

// Export report (downloads a .txt file)
exportBtn.addEventListener("click", () => {
  if (!lastAnalysis) return;

  const lines = [];
  lines.push("ScamShield NG — Analysis Report");
  lines.push("--------------------------------");
  lines.push(`Date: ${lastAnalysis.analyzedAt}`);
  lines.push(`Risk Level: ${lastAnalysis.level}`);
  lines.push(`Risk Score: ${lastAnalysis.score}%`);
  lines.push("");
  lines.push("Input:");
  lines.push(lastAnalysis.input);
  lines.push("");
  lines.push("Detected Factors:");
  if (lastAnalysis.factors.length === 0) {
    lines.push("- None");
  } else {
    lastAnalysis.factors.forEach(f => {
      lines.push(`- ${f.label}${f.points ? ` (+${f.points}%)` : ""}`);
    });
  }
  lines.push("");
  lines.push("Recommended Actions:");
  lastAnalysis.actions.forEach(a => lines.push(`- ${a}`));

  if (lastAnalysis.urls && lastAnalysis.urls.length > 0) {
    lines.push("");
    lines.push("Links Detected:");
    lastAnalysis.urls.forEach(u => lines.push(`- ${u}`));
  }

  const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);

  const a = document.createElement("a");
  a.href = url;
  a.download = `scamshield-report-${Date.now()}.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();

  URL.revokeObjectURL(url);
});

// Report Scam — save to LocalStorage
reportBtn.addEventListener("click", () => {
  if (!lastAnalysis) return;

  const reports = loadReports();

  const report = {
    input: lastAnalysis.input,
    score: lastAnalysis.score,
    level: lastAnalysis.level,
    badgeClass: lastAnalysis.badgeClass,
    factors: lastAnalysis.factors,
    urls: lastAnalysis.urls || [],
    reportedAt: new Date().toISOString(),
  };

  reports.unshift(report);
  saveReports(reports.slice(0, 50)); // keep max 50

  renderReports();

  reportBtn.textContent = "✅ Reported";
  setTimeout(() => (reportBtn.textContent = "🚩 Report Scam"), 1200);
});

clearReportsBtn.addEventListener("click", () => {
  localStorage.removeItem(REPORTS_KEY);
  renderReports();
});

// Run on page load
renderReports();

// =========================
// Password Strength (simple MVP)
// =========================
const pwdInput = document.getElementById("pwdInput");
const pwdBar = document.getElementById("pwdBar");
const pwdStatus = document.getElementById("pwdStatus");
const pwdTips = document.getElementById("pwdTips");

function passwordStrength(pwd) {
  const tips = [];
  let score = 0;

  if (pwd.length >= 8) score += 25; else tips.push("Use at least 8 characters.");
  if (pwd.length >= 12) score += 10;

  if (/[a-z]/.test(pwd)) score += 15; else tips.push("Add lowercase letters.");
  if (/[A-Z]/.test(pwd)) score += 15; else tips.push("Add uppercase letters.");
  if (/\d/.test(pwd)) score += 15; else tips.push("Add numbers.");
  if (/[^A-Za-z0-9]/.test(pwd)) score += 20; else tips.push("Add symbols (e.g., @ # !).");

  if (/password|1234|qwerty|admin/i.test(pwd)) {
    score -= 20;
    tips.push("Avoid common passwords like 'password' or '1234'.");
  }

  score = clamp(score, 0, 100);

  let label = "Weak";
  if (score >= 75) label = "Strong";
  else if (score >= 45) label = "Medium";

  return { score, label, tips };
}

pwdInput.addEventListener("input", () => {
  const pwd = pwdInput.value;
  if (!pwd) {
    pwdBar.style.width = "0%";
    pwdStatus.textContent = "—";
    pwdTips.innerHTML = "";
    return;
  }

  const r = passwordStrength(pwd);
  pwdBar.style.width = `${r.score}%`;
  pwdStatus.textContent = `${r.label} (${r.score}%)`;

  pwdTips.innerHTML = "";
  r.tips.forEach((t) => {
    const li = document.createElement("li");
    li.textContent = t;
    pwdTips.appendChild(li);
  });
});

// =========================
// Quiz — 5 questions + score
// =========================
const quizProgress = document.getElementById("quizProgress");
const quizQuestion = document.getElementById("quizQuestion");
const quizOptions = document.getElementById("quizOptions");
const quizFeedback = document.getElementById("quizFeedback");
const quizScore = document.getElementById("quizScore");

const quizPrevBtn = document.getElementById("quizPrevBtn");
const quizNextBtn = document.getElementById("quizNextBtn");
const quizRestartBtn = document.getElementById("quizRestartBtn");

const QUIZ = [
  {
    q: "A bank asks for your OTP via WhatsApp. What should you do?",
    options: [
      "Send the OTP quickly",
      "Ignore and verify via official bank app/number",
      "Click the link they sent first",
      "Forward the OTP to a friend to confirm",
    ],
    correctIndex: 1,
    explain: "Banks should never request OTP via WhatsApp/SMS. Verify using official channels only.",
  },
  {
    q: "Which link is most suspicious?",
    options: [
      "https://www.mybank.com/login",
      "https://mybank.com/security",
      "http://mybank-secure-login.xyz/verify",
      "https://mybank.com/help",
    ],
    correctIndex: 2,
    explain: "Scammers often use look-alike domains and risky extensions, plus non-secure http links.",
  },
  {
    q: "A message says: 'Act now! You will be arrested if you don’t pay today!' What is this?",
    options: [
      "Normal reminder",
      "Fear/urgency scam tactic",
      "Customer support",
      "Official legal notice",
    ],
    correctIndex: 1,
    explain: "Threat + urgency is a common social engineering tactic used in scams.",
  },
  {
    q: "What should you do BEFORE paying an online vendor you don’t know?",
    options: [
      "Pay immediately to secure the item",
      "Ask for verified reviews + do a reverse image search",
      "Share your card details to speed up payment",
      "Send your BVN for confirmation",
    ],
    correctIndex: 1,
    explain: "Verify identity and proof (reviews, history, reverse image search). Never share BVN/card details.",
  },
  {
    q: "The strongest password among these is:",
    options: [
      "Joshua123",
      "password2026",
      "J0shuaAdeyanju",
      "G7!kP@2z#Qm9",
    ],
    correctIndex: 3,
    explain: "Strong passwords are long, random, and include mixed character types.",
  },
];

let quizIndex = 0;
let quizAnswers = new Array(QUIZ.length).fill(null);

function renderQuiz() {
  const total = QUIZ.length;
  const item = QUIZ[quizIndex];

  quizProgress.textContent = `Question ${quizIndex + 1}/${total}`;
  quizQuestion.textContent = item.q;

  quizOptions.innerHTML = "";
  item.options.forEach((opt, idx) => {
    const btn = document.createElement("button");
    btn.className = "btn btn-ghost";
    btn.type = "button";
    btn.textContent = opt;

    if (quizAnswers[quizIndex] === idx) {
      btn.style.borderColor = "var(--primary)";
      btn.style.boxShadow = "0 0 0 4px rgba(11, 95, 255, 0.14)";
    }

    btn.addEventListener("click", () => {
      quizAnswers[quizIndex] = idx;
      quizFeedback.hidden = false;
      const correct = idx === item.correctIndex;
      quizFeedback.textContent = correct ? `✅ Correct. ${item.explain}` : `❌ Not correct. ${item.explain}`;
      renderQuiz();
    });

    quizOptions.appendChild(btn);
  });

  quizPrevBtn.disabled = quizIndex === 0;
  quizNextBtn.textContent = (quizIndex === total - 1) ? "Finish" : "Next →";

  quizScore.hidden = true;
  quizRestartBtn.hidden = true;
}

function computeQuizScore() {
  let correct = 0;
  QUIZ.forEach((item, i) => {
    if (quizAnswers[i] === item.correctIndex) correct += 1;
  });
  return { correct, total: QUIZ.length, percent: Math.round((correct / QUIZ.length) * 100) };
}

quizPrevBtn.addEventListener("click", () => {
  if (quizIndex > 0) {
    quizIndex -= 1;
    quizFeedback.hidden = true;
    renderQuiz();
  }
});

quizNextBtn.addEventListener("click", () => {
  const total = QUIZ.length;

  if (quizIndex === total - 1) {
    const s = computeQuizScore();

    quizScore.hidden = false;
    quizScore.textContent = `Your Score: ${s.correct}/${s.total} (${s.percent}%)`;

    quizRestartBtn.hidden = false;
    quizFeedback.hidden = false;

    if (s.percent >= 80) quizFeedback.textContent = "✅ Excellent! You can spot most scam patterns.";
    else if (s.percent >= 50) quizFeedback.textContent = "🟡 Good effort. Review the explanations and stay alert.";
    else quizFeedback.textContent = "🔴 You need more practice. Scammers rely on speed and panic—slow down and verify.";

    quizNextBtn.disabled = true;
    quizPrevBtn.disabled = true;
    return;
  }

  quizIndex += 1;
  quizFeedback.hidden = true;
  renderQuiz();
});

quizRestartBtn.addEventListener("click", () => {
  quizIndex = 0;
  quizAnswers = new Array(QUIZ.length).fill(null);
  quizNextBtn.disabled = false;
  quizPrevBtn.disabled = false;
  quizFeedback.hidden = true;
  quizScore.hidden = true;
  quizRestartBtn.hidden = true;
  renderQuiz();
});

renderQuiz();
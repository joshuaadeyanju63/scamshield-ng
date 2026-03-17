// ===============================
// SCAM MESSAGE CHECKER
// ===============================

const scamInput = document.getElementById("scamInput");
const analyzeBtn = document.getElementById("analyzeBtn");
const results = document.getElementById("results");
const riskBadge = document.getElementById("riskBadge");
const riskScore = document.getElementById("riskScore");
const factorList = document.getElementById("factorList");

const reportBtn = document.getElementById("reportBtn");
const reportsBox = document.getElementById("reportsBox");

let lastScamMessage = "";

// Scam keywords
const scamRules = [
  { keyword: "urgent", points: 15, reason: "Urgency language detected" },
  { keyword: "immediately", points: 15, reason: "Urgency language detected" },
  { keyword: "account suspended", points: 20, reason: "Threat language detected" },
  { keyword: "account blocked", points: 20, reason: "Threat language detected" },
  { keyword: "click here", points: 15, reason: "Suspicious call-to-action detected" },
  { keyword: "bit.ly", points: 20, reason: "Shortened link detected" },
  { keyword: "otp", points: 25, reason: "OTP request detected" },
  { keyword: "verification code", points: 25, reason: "Verification code request detected" },
  { keyword: "send money", points: 20, reason: "Financial request detected" },
  { keyword: "transfer", points: 20, reason: "Money transfer language detected" },
  { keyword: "double your money", points: 25, reason: "Investment scam pattern detected" },
  { keyword: "guaranteed return", points: 25, reason: "Investment scam promise detected" },
  { keyword: "loan approved", points: 20, reason: "Loan scam pattern detected" },
  { keyword: "no bvn", points: 20, reason: "Suspicious loan wording detected" },
  { keyword: "claim now", points: 15, reason: "Pressure language detected" }
];

analyzeBtn.addEventListener("click", () => {
  const message = scamInput.value.trim().toLowerCase();
  lastScamMessage = scamInput.value.trim();

  if (!message) {
    alert("Please paste a suspicious message first.");
    return;
  }

  let score = 0;
  let factors = [];

  scamRules.forEach(rule => {
    if (message.includes(rule.keyword)) {
      score += rule.points;
      factors.push(`${rule.reason} (+${rule.points})`);
    }
  });

  // Extra checks
  const exclamations = (message.match(/!/g) || []).length;
  if (exclamations >= 3) {
    score += 10;
    factors.push("Too many exclamation marks detected (+10)");
  }

  const upperOriginal = scamInput.value;
  const upperLetters = (upperOriginal.match(/[A-Z]/g) || []).length;
  const totalLetters = (upperOriginal.match(/[A-Za-z]/g) || []).length;
  if (totalLetters > 10 && upperLetters / totalLetters > 0.4) {
    score += 10;
    factors.push("Excessive capital letters detected (+10)");
  }

  if (score > 100) score = 100;

  let level = "";
  let badgeClass = "";

  if (score <= 20) {
    level = "SAFE";
    badgeClass = "safe";
  } else if (score <= 45) {
    level = "SUSPICIOUS";
    badgeClass = "warning";
  } else {
    level = "HIGH RISK";
    badgeClass = "danger";
  }

  riskBadge.textContent = level;
  riskBadge.className = badgeClass;
  riskScore.textContent = `${score}%`;

  factorList.innerHTML = "";
  if (factors.length === 0) {
    factorList.innerHTML = "<li>No suspicious indicators detected.</li>";
  } else {
    factors.forEach(factor => {
      const li = document.createElement("li");
      li.textContent = factor;
      factorList.appendChild(li);
    });
  }

  results.hidden = false;
});

// ===============================
// COMMUNITY REPORTS (LOCAL STORAGE)
// ===============================

function loadReports() {
  const saved = localStorage.getItem("scamReports");
  return saved ? JSON.parse(saved) : [];
}

function saveReports(reports) {
  localStorage.setItem("scamReports", JSON.stringify(reports));
}

function displayReports() {
  const reports = loadReports();
  reportsBox.innerHTML = "";

  if (reports.length === 0) {
    reportsBox.innerHTML = "<p>No scam reports yet.</p>";
    return;
  }

  reports.forEach(report => {
    const div = document.createElement("div");
    div.className = "report-item";
    div.textContent = report;
    reportsBox.appendChild(div);
  });
}

reportBtn.addEventListener("click", () => {
  if (!lastScamMessage) {
    alert("Analyze a message first before reporting.");
    return;
  }

  const reports = loadReports();
  reports.unshift(lastScamMessage);

  // Keep only latest 5
  const latestReports = reports.slice(0, 5);
  saveReports(latestReports);
  displayReports();

  alert("Scam report saved successfully.");
});

displayReports();

// ===============================
// PHISHING LINK INSPECTOR
// ===============================

const linkInput = document.getElementById("linkInput");
const inspectBtn = document.getElementById("inspectBtn");
const linkResult = document.getElementById("linkResult");
const domainName = document.getElementById("domainName");
const protocolType = document.getElementById("protocolType");
const tldName = document.getElementById("tldName");
const linkIndicators = document.getElementById("linkIndicators");
const linkVerdict = document.getElementById("linkVerdict");
const safeBrowsingStatus = document.getElementById("safeBrowsingStatus");
const urlscanReport = document.getElementById("urlscanReport");

inspectBtn.addEventListener("click", async () => {
  const url = linkInput.value.trim();

  if (!url) {
    alert("Please paste a suspicious URL first.");
    return;
  }

  try {
    // Local parsing first
    const parsedUrl = new URL(url);

    domainName.textContent = parsedUrl.hostname;
    protocolType.textContent = parsedUrl.protocol.replace(":", "");
    const domainParts = parsedUrl.hostname.split(".");
    tldName.textContent = domainParts[domainParts.length - 1];

    // Call backend API
    const response = await fetch("/api/check-url", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ url })
    });

    const data = await response.json();

    if (!response.ok) {
      alert(data.error || "Failed to inspect URL");
      return;
    }

    // Verdict
    linkVerdict.textContent = data.verdict;

    // Safe Browsing result
    if (data.safeBrowsing && data.safeBrowsing.checked) {
      safeBrowsingStatus.textContent = data.safeBrowsing.flagged ? "Flagged" : "Not flagged";
    } else {
      safeBrowsingStatus.textContent = "Not configured";
    }

    // urlscan result
    if (data.urlscan && data.urlscan.result) {
      urlscanReport.innerHTML = `<a href="${data.urlscan.result}" target="_blank">View Report</a>`;
    } else {
      urlscanReport.textContent = "Not configured";
    }

    // Combine API reasons with your own local checks
    let indicators = [...(data.reasons || [])];

    if (parsedUrl.protocol === "http:") {
      if (!indicators.includes("Non-secure HTTP detected")) {
        indicators.push("Non-secure HTTP detected");
      }
    }

    const riskyTlds = ["xyz", "top", "click", "info", "site", "live", "online", "icu"];
    if (riskyTlds.includes(domainParts[domainParts.length - 1])) {
      if (!indicators.includes("Risky top-level domain detected")) {
        indicators.push("Risky top-level domain detected");
      }
    }

    const shorteners = ["bit.ly", "tinyurl.com", "rb.gy", "t.co", "is.gd"];
    if (shorteners.includes(parsedUrl.hostname)) {
      if (!indicators.includes("URL shortener detected")) {
        indicators.push("URL shortener detected");
      }
    }

    const digits = (url.match(/\d/g) || []).length;
    if (digits >= 6) {
      if (!indicators.includes("Number-heavy URL detected")) {
        indicators.push("Number-heavy URL detected");
      }
    }

    // Display indicators
    linkIndicators.innerHTML = "";
    if (indicators.length === 0) {
      linkIndicators.innerHTML = "<li>No obvious suspicious indicators detected.</li>";
    } else {
      indicators.forEach(indicator => {
        const li = document.createElement("li");
        li.textContent = indicator;
        linkIndicators.appendChild(li);
      });
    }

    linkResult.hidden = false;
  } catch (error) {
    alert("Please enter a valid URL starting with http:// or https://");
  }
});

// ===============================
// QUIZ SECTION
// ===============================

const quizQuestion = document.getElementById("quizQuestion");
const quizOptions = document.getElementById("quizOptions");
const quizScore = document.getElementById("quizScore");

const quizData = [
  {
    question: "A bank asks for your OTP through WhatsApp. What should you do?",
    options: [
      "Send it immediately",
      "Ignore it and verify through official bank channels",
      "Forward it to a friend",
      "Click the link first"
    ],
    answer: 1
  },
  {
    question: "Which link looks more suspicious?",
    options: [
      "https://gtbank.com",
      "http://secure-login-bank.xyz",
      "https://schoolportal.edu.ng",
      "https://github.com"
    ],
    answer: 1
  },
  {
    question: "What is a common phishing sign?",
    options: [
      "Secure HTTPS link",
      "Official domain name",
      "Urgent request for password or OTP",
      "Educational content page"
    ],
    answer: 2
  }
];

let currentQuestion = 0;
let score = 0;

function loadQuiz() {
  const current = quizData[currentQuestion];
  quizQuestion.textContent = current.question;
  quizOptions.innerHTML = "";

  current.options.forEach((option, index) => {
    const div = document.createElement("div");
    div.className = "quiz-option";
    div.textContent = option;

    div.addEventListener("click", () => {
      if (index === current.answer) {
        score++;
      }
      currentQuestion++;
      loadNextStep();
    });

    quizOptions.appendChild(div);
  });
}

function loadNextStep() {
  if (currentQuestion < quizData.length) {
    loadQuiz();
  } else {
    quizQuestion.textContent = "Quiz Completed";
    quizOptions.innerHTML = "";
    quizScore.hidden = false;
    quizScore.textContent = `Your Score: ${score} / ${quizData.length}`;
  }
}

loadQuiz();
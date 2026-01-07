const pwInput = document.getElementById("password");
const bar = document.getElementById("strength-fill");
const ratingEl = document.getElementById("rating");
const entropyEl = document.getElementById("entropy");
const pwnedEl = document.getElementById("pwned");
const feedbackEl = document.getElementById("feedback");
const consoleEl = document.getElementById("console");
const breachCard = document.getElementById("breach-card");
const scanBtn = document.getElementById("scan-btn");
const toggleVisibility = document.getElementById("toggle-visibility");

let timeoutId = null;
let lastPassword = "";

function logLine(text) {
    if (!consoleEl) return;
    const line = document.createElement("div");
    line.className = "console-line";
    line.textContent = text;
    consoleEl.appendChild(line);
    consoleEl.scrollTop = consoleEl.scrollHeight;
}

if (toggleVisibility && pwInput) {
    toggleVisibility.addEventListener("click", () => {
        if (pwInput.type === "password") {
            pwInput.type = "text";
            toggleVisibility.textContent = "🙈";
        } else {
            pwInput.type = "password";
            toggleVisibility.textContent = "👁";
        }
    });
}

function triggerScan() {
    const pw = pwInput.value;
    if (!pw) return;
    checkPassword(pw);
}

if (scanBtn) {
    scanBtn.addEventListener("click", triggerScan);
}

if (pwInput) {
    pwInput.addEventListener("input", () => {
        const pw = pwInput.value;
        lastPassword = pw;
        clearTimeout(timeoutId);
        if (!pw) {
            bar.style.width = "0%";
            bar.style.backgroundColor = "#ef4444";
            ratingEl.textContent = "Waiting for input…";
            entropyEl.textContent = "-";
            pwnedEl.textContent = "Not scanned";
            feedbackEl.innerHTML = "";
            breachCard.classList.remove("breached");
            return;
        }
        timeoutId = setTimeout(() => checkPassword(pw), 350);
    });
}

function checkPassword(password) {
    logLine("[SCAN] Starting analysis…");
    fetch("/api/check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password }),
        })
        .then((res) => res.json())
        .then((data) => {
            updateUI(data);
            logLine(
                `[RESULT] Score=${data.score} Rating=${data.rating} Entropy=${data.entropy} bits`
            );
            if (data.pwned_count > 0) {
                logLine(
                    `[ALERT] Password found in breach ${data.pwned_count} times.`
                );
            } else {
                logLine("[OK] No breach match detected.");
            }
        })
        .catch((err) => {
            console.error(err);
            logLine("[ERROR] Unable to contact analyzer service.");
        });
}

function updateUI(data) {
    const { score, rating, entropy, pwned_count, feedback } = data;
    const percent = (score / 5) * 100;
    bar.style.width = percent + "%";

    let color = "#ef4444";
    let glow = "0 0 10px rgba(239,68,68,0.7)";
    if (score === 2) {
        color = "#f97316";
        glow = "0 0 10px rgba(249,115,22,0.7)";
    }
    if (score === 3) {
        color = "#eab308";
        glow = "0 0 10px rgba(234,179,8,0.7)";
    }
    if (score === 4) {
        color = "#22c55e";
        glow = "0 0 12px rgba(34,197,94,0.8)";
    }
    if (score === 5) {
        color = "#22c55e";
        glow = "0 0 18px rgba(34,197,94,1)";
    }
    bar.style.backgroundColor = color;
    bar.style.boxShadow = glow;

    ratingEl.textContent = `Strength: ${rating}`;
    entropyEl.textContent = `${entropy} bits`;

    if (pwned_count > 0) {
        pwnedEl.textContent = `Breached (${pwned_count} times)`;
        breachCard.classList.add("breached");
    } else {
        pwnedEl.textContent = "No known breaches";
        breachCard.classList.remove("breached");
    }

    feedbackEl.innerHTML = "";
    if (feedback.length === 0) {
        const li = document.createElement("li");
        li.textContent = "Looks good. Consider using a password manager and unique password per site.";
        feedbackEl.appendChild(li);
    } else {
        feedback.forEach((msg) => {
            const li = document.createElement("li");
            li.textContent = msg;
            feedbackEl.appendChild(li);
        });
    }
}
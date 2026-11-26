const SAMPLES = [
  {
    patient_id: "PT-1042",
    patient_name: "Rahul Verma",
    blood_group: "O+",
    diagnosis: "Acute Appendicitis",
    prescription: "Amoxicillin 500mg twice daily; schedule surgical consult",
  },
  {
    patient_id: "PT-2089",
    patient_name: "Ananya Deshmukh",
    blood_group: "A-",
    diagnosis: "Type 2 Diabetes — Routine Review",
    prescription: "Metformin 500mg after dinner; HbA1c recheck in 90 days",
  },
  {
    patient_id: "PT-3317",
    patient_name: "Vikram Kulkarni",
    blood_group: "B+",
    diagnosis: "Hypertension Stage 1",
    prescription: "Amlodipine 5mg once daily; low-sodium diet",
  },
];

let sampleIdx = 0;
let originalPacket = null;
let lastValidPacket = null;

const el = (id) => document.getElementById(id);

function loadSample() {
  const s = SAMPLES[sampleIdx % SAMPLES.length];
  sampleIdx += 1;
  el("patient_id").value = s.patient_id;
  el("patient_name").value = s.patient_name;
  el("blood_group").value = s.blood_group;
  el("diagnosis").value = s.diagnosis;
  el("prescription").value = s.prescription;
  el("sender-error").classList.add("hidden");
}

async function handleNewDhSession() {
  const btn = el("new-dh-btn");
  btn.disabled = true;
  try {
    const res = await fetch("/api/dh/handshake", { method: "POST" });
    const data = await res.json();
    const s = data.session;

    el("dh-session-id").textContent = `Session #${s.session_id}`;
    el("pill-kenc").textContent = s.enc_key_preview;
    el("pill-kmac").textContent = s.mac_key_preview;
    el("dh-pub-a").textContent = s.clinic_pub_preview;
    el("dh-pub-b").textContent = s.hospital_pub_preview;
    el("dh-secret").textContent = s.shared_secret_preview;

    const strip = el("dh-strip");
    strip.classList.add("flash");
    setTimeout(() => strip.classList.remove("flash"), 500);
  } finally {
    btn.disabled = false;
  }
}

function setTamperState(isTampered, note = "") {
  const badge = el("tamper-badge");
  const noteEl = el("tamper-note");
  const cipherEl = el("net-ciphertext");
  const resetBtn = el("reset-btn");

  if (isTampered) {
    badge.classList.remove("hidden");
    cipherEl.classList.add("tampered");
    resetBtn.disabled = false;
    if (note) {
      noteEl.textContent = note;
      noteEl.classList.remove("hidden");
    }
  } else {
    badge.classList.add("hidden");
    noteEl.classList.add("hidden");
    noteEl.textContent = "";
    cipherEl.classList.remove("tampered");
    resetBtn.disabled = true;
  }
}

function setPipeStep(stepId, state, label) {
  const badge = el(stepId).querySelector(".pipe-badge");
  badge.className = `pipe-badge ${state}`;
  badge.textContent = label;
}

async function handleEncrypt(event) {
  event.preventDefault();
  const errEl = el("sender-error");
  errEl.classList.add("hidden");

  const payload = {
    patient_id: el("patient_id").value,
    patient_name: el("patient_name").value,
    blood_group: el("blood_group").value,
    diagnosis: el("diagnosis").value,
    prescription: el("prescription").value,
  };

  const res = await fetch("/api/encrypt", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();

  if (!res.ok) {
    errEl.textContent = data.error || "Encryption failed.";
    errEl.classList.remove("hidden");
    return;
  }

  originalPacket = data.packet;
  el("net-iv").textContent = originalPacket.iv;
  el("net-ciphertext").value = originalPacket.ciphertext;
  el("net-hmac").textContent = originalPacket.hmac;

  el("network-empty").classList.add("hidden");
  el("network-active").classList.remove("hidden");
  setTamperState(false);

  el("receiver-active").classList.add("hidden");
  el("receiver-empty").classList.remove("hidden");
}

function handleTamper() {
  if (!originalPacket) return;
  const current = el("net-ciphertext").value.trim();
  if (!current) return;

  const idx = Math.floor(current.length / 2);
  const origChar = current[idx];
  const replacement = origChar.toLowerCase() === "f" ? "0" : "f";
  const modified = current.slice(0, idx) + replacement + current.slice(idx + 1);

  el("net-ciphertext").value = modified;
  setTamperState(true, `Flipped char #${idx}: '${origChar}' → '${replacement}'`);
}

function handleReset() {
  if (!originalPacket) return;
  el("net-ciphertext").value = originalPacket.ciphertext;
  setTamperState(false);
}

async function deliverPacket(packet) {
  const res = await fetch("/api/deliver", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(packet),
  });
  const data = await res.json();

  el("receiver-empty").classList.add("hidden");
  el("receiver-active").classList.remove("hidden");

  const banner = el("verdict-banner");
  el("rx-expected-hmac").textContent = data.expected_hmac || "(invalid payload)";
  el("rx-received-hmac").textContent = data.received_hmac || "(none)";

  if (data.authenticated) {
    banner.className = "verdict-banner ok";
    banner.textContent = "✓ AUTHENTICATED & DECRYPTED";

    setPipeStep("step-hmac", "pass", "PASS");
    setPipeStep("step-replay", "pass", "PASS");
    setPipeStep("step-decrypt", "pass", "DECRYPTED");

    const r = data.record;
    el("record-details").innerHTML = `
      <dt>Patient ID</dt><dd>${escapeHtml(r.patient_id)}</dd>
      <dt>Name</dt><dd>${escapeHtml(r.patient_name)}</dd>
      <dt>Blood Group</dt><dd>${escapeHtml(r.blood_group)}</dd>
      <dt>Diagnosis</dt><dd>${escapeHtml(r.diagnosis)}</dd>
      <dt>Prescription</dt><dd>${escapeHtml(r.prescription)}</dd>
    `;
    el("decrypted-card").classList.remove("hidden");
    el("blocked-card").classList.add("hidden");

    lastValidPacket = { ...packet };
    el("replay-btn").classList.remove("hidden");
  } else {
    banner.className = "verdict-banner fail";
    banner.textContent = data.hmac_valid
      ? "✕ REPLAY ATTACK BLOCKED"
      : "✕ AUTHENTICATION FAILED — TAMPERED";

    setPipeStep("step-hmac", data.hmac_valid ? "pass" : "fail", data.hmac_valid ? "PASS" : "FAIL");
    if (!data.hmac_valid) {
      setPipeStep("step-replay", "skip", "SKIPPED");
      setPipeStep("step-decrypt", "fail", "BLOCKED");
    } else {
      setPipeStep("step-replay", "fail", "DUPLICATE");
      setPipeStep("step-decrypt", "fail", "BLOCKED");
    }

    el("blocked-reason").textContent = data.error;
    el("blocked-card").classList.remove("hidden");
    el("decrypted-card").classList.add("hidden");
  }
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

document.addEventListener("DOMContentLoaded", () => {
  loadSample();

  el("new-dh-btn").addEventListener("click", handleNewDhSession);
  el("load-sample-btn").addEventListener("click", loadSample);
  el("record-form").addEventListener("submit", handleEncrypt);
  el("tamper-btn").addEventListener("click", handleTamper);
  el("reset-btn").addEventListener("click", handleReset);

  el("net-ciphertext").addEventListener("input", () => {
    if (!originalPacket) return;
    const isChanged = el("net-ciphertext").value.trim() !== originalPacket.ciphertext;
    setTamperState(isChanged, isChanged ? "Manually edited" : "");
  });

  el("forward-btn").addEventListener("click", () => {
    if (!originalPacket) return;
    deliverPacket({
      iv: originalPacket.iv,
      ciphertext: el("net-ciphertext").value.trim(),
      hmac: originalPacket.hmac,
    });
  });

  el("replay-btn").addEventListener("click", () => {
    if (!lastValidPacket) return;
    deliverPacket(lastValidPacket);
  });
});

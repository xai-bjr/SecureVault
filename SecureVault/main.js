/* ══════════════════════════════════════════════════════════════════════════
   SECURE VAULT V2 — client

   One file, two pages. The auth block runs when #auth-config is present, the
   operations block when #vault-config is. Shared helpers sit at the top.

   A standing rule for everything below: the browser is not a trust boundary.
   The entropy meter, the disabled submit button and the lockdown countdown
   are feedback, not enforcement. Every one of them has a server-side twin in
   auth.py and routes.py, and that twin is what actually decides.
   ══════════════════════════════════════════════════════════════════════════ */

(() => {
  "use strict";

  const CSRF = document.querySelector('meta[name="csrf-token"]')?.content || "";

  // ── Formatting ──────────────────────────────────────────────────────────
  const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];
  function fmtBytes(n) {
    if (!Number.isFinite(n) || n < 0) return "—";
    let i = 0;
    let v = n;
    while (v >= 1024 && i < UNITS.length - 1) { v /= 1024; i += 1; }
    return `${i === 0 ? v : v.toFixed(v < 10 ? 1 : 0)} ${UNITS[i]}`;
  }

  function fmtClock(totalSeconds) {
    const s = Math.max(0, Math.floor(totalSeconds));
    const d = Math.floor(s / 86400);
    const h = String(Math.floor((s % 86400) / 3600)).padStart(2, "0");
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
    const sec = String(s % 60).padStart(2, "0");
    return d ? `${d}d ${h}:${m}:${sec}` : `${h}:${m}:${sec}`;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    const days = (Date.now() - d.getTime()) / 86400000;
    if (days < 1) return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (days < 7) return `${Math.floor(days)}d ago`;
    return d.toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
  }

  // ── Toasts ──────────────────────────────────────────────────────────────
  const toastHost = document.getElementById("toasts");
  function toast(message, kind = "info", ttl = 4200) {
    if (!toastHost) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message; // never innerHTML: messages carry filenames
    toastHost.appendChild(el);
    setTimeout(() => {
      el.classList.add("leaving");
      setTimeout(() => el.remove(), 220);
    }, ttl);
  }

  // ── API helper ──────────────────────────────────────────────────────────
  async function api(path, options = {}) {
    const opts = { credentials: "same-origin", ...options };
    opts.headers = { "X-CSRFToken": CSRF, ...(options.headers || {}) };
    const res = await fetch(path, opts);
    if (res.status === 401) {
      window.location.href = "/unlock";
      throw new Error("locked");
    }
    let data = null;
    try { data = await res.json(); } catch { /* empty body is acceptable */ }
    if (!res.ok) throw new Error(data?.message || `Request failed (${res.status})`);
    return data;
  }

  /* ════════════════════════════════════════════════════════════════════════
     PART 1 — AUTHENTICATION TERMINAL
     ════════════════════════════════════════════════════════════════════════ */
  const authCfg = document.getElementById("auth-config");
  if (authCfg) initAuth(authCfg);

  function initAuth(cfgEl) {
    const CFG = {
      firstRun: cfgEl.dataset.firstRun === "1",
      minLength: Number(cfgEl.dataset.minLength || 14),
      minBits: Number(cfgEl.dataset.minBits || 70),
      waiverLength: Number(cfgEl.dataset.waiverLength || 20),
      timeCost: Number(cfgEl.dataset.timeCost || 3),
      memoryKiB: Number(cfgEl.dataset.memoryKib || 262144),
      parallelism: Number(cfgEl.dataset.parallelism || 4),
      lockoutSeconds: Number(cfgEl.dataset.lockoutSeconds || 0),
    };

    // ── Reveal toggle ─────────────────────────────────────────────────────
    const pw = document.getElementById("password");
    const reveal = document.getElementById("reveal");
    reveal?.addEventListener("click", () => {
      const showing = pw.type === "text";
      pw.type = showing ? "password" : "text";
      reveal.textContent = showing ? "Show" : "Hide";
      reveal.setAttribute("aria-pressed", String(!showing));
      pw.focus();
    });

    // ── Lockdown overlay ──────────────────────────────────────────────────
    // Purely a display of state the server already holds. Closing this
    // overlay, clearing storage or reloading does nothing to the ban: it
    // lives in the server's lockout table, keyed by source address.
    const lockdown = document.getElementById("lockdown");
    if (CFG.lockoutSeconds > 0 && lockdown) {
      lockdown.hidden = false;
      document.getElementById("password")?.setAttribute("disabled", "disabled");
      document.getElementById("confirm")?.setAttribute("disabled", "disabled");
      document.getElementById("submit-btn")?.setAttribute("disabled", "disabled");

      const timerEl = document.getElementById("lockdown-timer");
      let left = CFG.lockoutSeconds;
      const tick = () => {
        const m = String(Math.floor(left / 60)).padStart(2, "0");
        const s = String(left % 60).padStart(2, "0");
        timerEl.textContent = `${m}:${s}`;
        if (left <= 0) window.location.reload();
        left -= 1;
      };
      tick();
      setInterval(tick, 1000);
    }

    if (!CFG.firstRun) return; // the meter only runs during key generation

    /* ══════════════════════════════════════════════════════════════════════
       ENTROPY ESTIMATION

       Entropy is a property of how a password was *generated*, not of the
       string itself, so any estimate from the string alone is a guess. The
       honest way to guess is to take the MINIMUM across several attack
       models, because a real attacker picks the cheapest one.

       "Tr0ub4dor&3" scores 72 bits under naive charset maths and about 28
       once you model leetspeak over a dictionary. Showing the 72 would be a
       lie that makes the user less safe.
       ══════════════════════════════════════════════════════════════════════ */

    const COMMON = new Set([
      "password", "passwd", "letmein", "welcome", "admin", "administrator", "root",
      "qwerty", "qwertyuiop", "asdfgh", "zxcvbn", "monkey", "dragon", "master",
      "sunshine", "princess", "football", "baseball", "iloveyou", "trustno",
      "secret", "secure", "vault", "login", "abc", "test", "guest", "user",
      "shadow", "michael", "jennifer", "superman", "batman", "hunter", "freedom",
      "whatever", "computer", "internet", "server", "system", "access", "changeme",
      "summer", "winter", "spring", "autumn", "january", "december", "hello",
    ]);

    const LEET = { 4: "a", "@": "a", 3: "e", 1: "i", "!": "i", 0: "o", $: "s", 5: "s", 7: "t", "+": "t", 8: "b" };

    function poolSize(s) {
      let pool = 0;
      if (/[a-z]/.test(s)) pool += 26;
      if (/[A-Z]/.test(s)) pool += 26;
      if (/[0-9]/.test(s)) pool += 10;
      if (/[^a-zA-Z0-9]/.test(s)) pool += 33;
      return pool;
    }

    function analyse(password) {
      if (!password) return { bits: 0, model: "awaiting input", flags: [] };
      const flags = [];
      const pool = poolSize(password);

      // Model A — raw charset search.
      const charsetBits = password.length * Math.log2(pool || 1);

      // Model D — low-variety / repeated pattern. An attacker enumerating
      // short patterns and their repetitions breaks "aaaaaaaaaaaaaaaa" in
      // single-digit bits however long it is, so charge for the distinct
      // characters plus the length rather than for every position.
      const unique = new Set(password).size;
      const patternBits = unique * Math.log2(pool || 1) + Math.log2(password.length);
      if (unique / password.length < 0.6) flags.push("low character variety");

      // Model B — dictionary with leetspeak normalised away.
      const flat = password.toLowerCase().replace(/[4@31!0$57+8]/g, (c) => LEET[c] ?? c);
      let dictBits = charsetBits;
      for (const token of COMMON) {
        if (token.length >= 4 && flat.includes(token)) {
          const saved = token.length * Math.log2(pool || 1) - 11;
          if (saved > 0) {
            dictBits = Math.min(dictBits, charsetBits - saved);
            flags.push(`contains "${token}"`);
          }
        }
      }

      // Model C — passphrase: separated words priced at ~12.9 bits each,
      // which is what a 7776-word list costs per word.
      const words = password.split(/[\s\-_.,/]+/).filter((w) => w.length >= 3 && /^[a-zA-Z]+$/.test(w));
      let phraseBits = charsetBits;
      if (words.length >= 3) {
        const wordChars = words.reduce((n, w) => n + w.length, 0);
        phraseBits = words.length * 12.9 + Math.max(0, password.length - wordChars) * 2;
      }

      // Keyboard runs and straight sequences.
      if (/(.)\1{2,}/.test(password)) flags.push("repeated run");
      if (/(abc|bcd|cde|123|234|345|456|567|678|789|qwe|wer|asd|zxc)/i.test(password)) {
        flags.push("keyboard or alphabet sequence");
        dictBits = Math.min(dictBits, charsetBits - 6);
      }

      const bits = Math.max(0, Math.min(charsetBits, dictBits, phraseBits, patternBits));
      let model = "charset search";
      if (bits === phraseBits && words.length >= 3) model = `passphrase · ${words.length} words`;
      if (bits === patternBits && patternBits < charsetBits) model = "repeated pattern";
      if (bits === dictBits && dictBits < charsetBits) model = "dictionary match";
      return { bits, model, flags };
    }

    /* ══════════════════════════════════════════════════════════════════════
       CRACK-TIME MODEL

       Derived from memory bandwidth rather than pulled from the air, so the
       number moves when you change the Argon2 parameters in .env.

       Argon2id at m MiB with t passes must touch its memory block once per
       pass, reading and writing, so each guess moves roughly:

           traffic = m_GiB × t × 2

       A top-tier accelerator has on the order of 1 TB/s of memory bandwidth,
       which is a hard physical ceiling regardless of how many cores it has.
       That is exactly why memory-hard KDFs beat GPUs: a 4090 has 16,384 cores
       but only ~1 TB/s and 24 GB, so at 256 MiB per guess it can hold fewer
       than a hundred concurrent instances and is bandwidth-starved anyway.
       ══════════════════════════════════════════════════════════════════════ */
    const GPU_BANDWIDTH_GBPS = 1000;
    const TRAFFIC_PASSES = 2; // one read + one write per pass
    const memGiB = CFG.memoryKiB / (1024 * 1024);
    const trafficPerGuessGB = memGiB * CFG.timeCost * TRAFFIC_PASSES;
    const guessesPerSecPerGpu = GPU_BANDWIDTH_GBPS / Math.max(trafficPerGuessGB, 1e-9);

    // A state-scale adversary: a million accelerators running flat out.
    const CLUSTER_GPUS = 1e6;
    const clusterRate = guessesPerSecPerGpu * CLUSTER_GPUS;
    // The same cluster against an unsalted single SHA-256, for contrast.
    const NAKED_RATE = 22e9 * CLUSTER_GPUS;

    function fmtDuration(seconds) {
      if (!Number.isFinite(seconds)) return "beyond estimate";
      if (seconds < 1) return "instant";
      if (seconds < 60) return `${seconds.toFixed(1)} seconds`;
      if (seconds < 3600) return `${(seconds / 60).toFixed(1)} minutes`;
      if (seconds < 86400) return `${(seconds / 3600).toFixed(1)} hours`;
      if (seconds < 31557600) return `${(seconds / 86400).toFixed(1)} days`;
      const years = seconds / 31557600;
      if (years < 1e3) return `${years.toFixed(1)} years`;
      if (years < 1e6) return `${(years / 1e3).toFixed(1)} thousand years`;
      if (years < 1e9) return `${(years / 1e6).toFixed(1)} million years`;
      if (years < 1e12) return `${(years / 1e9).toFixed(1)} billion years`;
      if (years < 1e15) return `${(years / 1e12).toFixed(1)} trillion years`;
      return `10^${Math.floor(Math.log10(years))} years`;
    }

    function crackSeconds(bits, rate) {
      // Average case is half the keyspace.
      return Math.pow(2, bits - 1) / rate;
    }

    // ── Segmented meter ───────────────────────────────────────────────────
    const SEGMENTS = 28;
    const segHost = document.getElementById("entropy-segments");
    const segs = [];
    for (let i = 0; i < SEGMENTS; i += 1) {
      const s = document.createElement("span");
      s.className = "seg";
      segHost.appendChild(s);
      segs.push(s);
    }

    // ── Checklist ─────────────────────────────────────────────────────────
    const CHECKS = [
      { id: "length", label: `Length ≥ ${CFG.minLength} characters` },
      { id: "entropy", label: `Estimated entropy ≥ ${CFG.minBits} bits` },
      { id: "composition", label: `3 of 4 character classes, or ${CFG.waiverLength}+ characters` },
      { id: "patterns", label: "No dictionary word or keyboard run" },
    ];
    const checkHost = document.getElementById("checklist");
    const checkEls = {};
    CHECKS.forEach((c) => {
      const row = document.createElement("div");
      row.className = "check";
      const mark = document.createElement("span");
      mark.className = "mark";
      mark.textContent = "×";
      const text = document.createElement("span");
      text.textContent = c.label;
      row.append(mark, text);
      checkHost.appendChild(row);
      checkEls[c.id] = { row, mark };
    });

    function setCheck(id, met) {
      const el = checkEls[id];
      if (!el) return;
      el.row.classList.toggle("met", met);
      el.mark.textContent = met ? "✓" : "×";
    }

    // ── Live evaluation ───────────────────────────────────────────────────
    const analysis = document.getElementById("analysis");
    const bitsOut = document.getElementById("bits-readout");
    const modelOut = document.getElementById("model-note");
    const crackOut = document.getElementById("crack-readout");
    const clusterOut = document.getElementById("cluster-note");
    const nakedOut = document.getElementById("naked-readout");
    const confirm = document.getElementById("confirm");
    const matchCheck = document.getElementById("match-check");
    const submitBtn = document.getElementById("submit-btn");
    const submitLabel = document.getElementById("submit-label");

    clusterOut.textContent =
      `${CLUSTER_GPUS.toExponential(0)} GPUs · ${Math.round(guessesPerSecPerGpu).toLocaleString()} guesses/s each`;

    function evaluate() {
      const value = pw.value;
      analysis.hidden = value.length === 0;

      const { bits, model, flags } = analyse(value);

      // Meter: 28 segments spanning 0–120 bits.
      const filled = Math.round((Math.min(bits, 120) / 120) * SEGMENTS);
      const tone = bits < 40 ? "on-red" : bits < CFG.minBits ? "on-amber" : "on-green";
      segs.forEach((s, i) => {
        s.className = "seg" + (i < filled ? ` ${tone}` : "");
      });

      bitsOut.innerHTML = "";
      bitsOut.append(
        document.createTextNode(bits.toFixed(1) + " "),
        Object.assign(document.createElement("span"), { textContent: "bits", style: "font-size:12px" })
      );
      bitsOut.className = `readout ${bits < 40 ? "red" : bits < CFG.minBits ? "amber" : "green"}`;
      modelOut.textContent = flags.length ? `${model} · ${flags[0]}` : model;

      const seconds = crackSeconds(bits, clusterRate);
      crackOut.textContent = value ? fmtDuration(seconds) : "—";
      crackOut.className = `readout ${seconds < 31557600 ? "red" : seconds < 31557600e6 ? "amber" : "green"}`;
      nakedOut.textContent = value
        ? `${fmtDuration(crackSeconds(bits, NAKED_RATE))} against a single unsalted SHA-256`
        : "—";

      // Gates.
      const okLength = value.length >= CFG.minLength;
      const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) => r.test(value)).length;
      const okComposition = classes >= 3 || value.length >= CFG.waiverLength;
      const okEntropy = bits >= CFG.minBits;
      const okPatterns = flags.length === 0;
      const okMatch = confirm.value.length > 0 && confirm.value === value;

      setCheck("length", okLength);
      setCheck("entropy", okEntropy);
      setCheck("composition", okComposition);
      setCheck("patterns", okPatterns);

      matchCheck.hidden = confirm.value.length === 0;
      matchCheck.classList.toggle("met", okMatch);
      matchCheck.querySelector(".mark").textContent = okMatch ? "✓" : "×";
      confirm.classList.toggle("ok", okMatch);
      confirm.classList.toggle("bad", confirm.value.length > 0 && !okMatch);

      pw.classList.toggle("ok", okLength && okEntropy && okComposition);
      pw.classList.toggle("bad", value.length > 0 && !(okLength && okEntropy));

      // Patterns are advisory — a flagged substring inside an otherwise
      // high-entropy passphrase is not a reason to block. The three hard
      // gates are the ones the server also enforces.
      const passed = okLength && okEntropy && okComposition && okMatch;
      submitBtn.disabled = !passed;
      submitLabel.textContent = passed
        ? "Threshold met · generate vault key"
        : okMatch || !confirm.value
          ? "Threshold not met"
          : "Entries do not match";
    }

    pw.addEventListener("input", evaluate);
    confirm.addEventListener("input", evaluate);
    evaluate();
  }

  /* ════════════════════════════════════════════════════════════════════════
     PART 2 — OPERATIONS TERMINAL
     ════════════════════════════════════════════════════════════════════════ */
  const vaultCfgEl = document.getElementById("vault-config");
  if (!vaultCfgEl) return;

  const CONFIG = {
    partBytes: Number(vaultCfgEl.dataset.partBytes || 4 * 1024 * 1024),
    maxFileBytes: Number(vaultCfgEl.dataset.maxFileBytes || 5 * 1024 ** 3),
    idleTimeout: Number(vaultCfgEl.dataset.idleTimeout || 900),
  };

  /* ── Telemetry ──────────────────────────────────────────────────────────
     Every figure rendered here was measured by the server. Nothing is
     simulated: an operator cannot tell invented data from measured data at a
     glance, so a panel that mixes the two teaches its user to distrust all of
     it. If a widget can't be backed by a measurement, it doesn't ship. */
  const SPARK_BARS = 60;
  const sparkHost = document.getElementById("tm-spark");
  const sparkBars = [];
  for (let i = 0; i < SPARK_BARS; i += 1) {
    const b = document.createElement("span");
    b.style.height = "1px";
    sparkHost.appendChild(b);
    sparkBars.push(b);
  }

  const feedHost = document.getElementById("tm-feed");
  let feedSignature = "";
  let uptimeBase = 0;
  let uptimeStamp = 0;

  function renderTelemetry(t) {
    uptimeBase = t.uptime_seconds;
    uptimeStamp = Date.now();

    document.getElementById("tm-sessions").textContent =
      `${t.sessions.active} unlocked session${t.sessions.active === 1 ? "" : "s"} · idle limit ${Math.round(t.sessions.idle_timeout / 60)}m`;

    document.getElementById("tm-aead").textContent = t.cipher.aead;
    document.getElementById("tm-kdf").textContent =
      `${t.cipher.kdf} · ${Math.round(t.cipher.memory_kib / 1024)} MiB · t=${t.cipher.time_cost} · p=${t.cipher.parallelism}`;
    document.getElementById("tm-suite").textContent = t.cipher.suite;

    document.getElementById("tm-files").textContent = t.storage.files;
    document.getElementById("tm-bytes").textContent = `${fmtBytes(t.storage.plaintext_bytes)} sealed`;
    document.getElementById("tm-overhead").textContent =
      `+${fmtBytes(t.storage.overhead_bytes)} tag and header overhead`;
    document.getElementById("tm-inflight").textContent =
      t.storage.uploads_in_flight ? `${t.storage.uploads_in_flight} in flight` : "";

    const q = t.defence.quarantined;
    document.getElementById("tm-quarantined").textContent = q;
    document.getElementById("tm-quarantined").className = `readout tabnum ${q ? "red" : ""}`;
    document.getElementById("tm-defence-pip").className = `pip ${q ? "red live" : ""}`;
    document.getElementById("defence-panel").classList.toggle("alert", q > 0);
    document.getElementById("tm-tracked").textContent =
      `${t.defence.tracked_addresses} addresses tracked · ${t.defence.lockout_attempts} strikes = ${Math.round(t.defence.lockout_duration / 60)}m ban`;

    // Sparkline of genuine request counts.
    const peak = Math.max(1, ...t.throughput);
    t.throughput.forEach((count, i) => {
      const bar = sparkBars[i];
      if (!bar) return;
      bar.style.height = `${Math.max(1, (count / peak) * 40)}px`;
      bar.classList.toggle("hot", count >= peak && peak > 1);
    });
    const recent = t.throughput.slice(-5).reduce((a, b) => a + b, 0) / 5;
    document.getElementById("tm-rate").textContent = `${recent.toFixed(1)} req/s`;

    // Audit feed — rebuilt only when the tail actually changed.
    const signature = t.events.map((e) => e.ts + e.text).join("|");
    if (signature !== feedSignature) {
      feedSignature = signature;
      feedHost.replaceChildren();
      t.events.slice().reverse().forEach((e) => {
        const row = document.createElement("div");
        const level = (e.level || "").toUpperCase();
        row.className = `feed-row fresh${level === "WARNING" ? " warn" : level === "ERROR" ? " error" : ""}`;
        const ts = document.createElement("span");
        ts.className = "t";
        ts.textContent = e.ts;
        const msg = document.createElement("span");
        msg.className = "m";
        msg.textContent = e.text; // log lines are data, never markup
        row.append(ts, msg);
        feedHost.appendChild(row);
      });
    }
  }

  async function pollTelemetry() {
    try {
      renderTelemetry(await api("/api/telemetry"));
      document.getElementById("link-state").textContent = "Channel active";
    } catch (err) {
      if (err.message !== "locked") {
        document.getElementById("link-state").textContent = "Channel degraded";
      }
    }
  }

  // Local uptime ticker between polls, so the readout counts smoothly
  // instead of jumping every three seconds.
  setInterval(() => {
    if (!uptimeStamp) return;
    const live = uptimeBase + (Date.now() - uptimeStamp) / 1000;
    document.getElementById("tm-uptime").textContent = fmtClock(live);
  }, 1000);

  pollTelemetry();
  setInterval(pollTelemetry, 3000);

  // ── File table ──────────────────────────────────────────────────────────
  const rowsEl = document.getElementById("file-rows");
  const emptyEl = document.getElementById("empty-state");
  const loadingEl = document.getElementById("loading-state");
  const summaryEl = document.getElementById("file-summary");

  function buildRow(file) {
    // Filenames are user-controlled data that round-tripped through encrypted
    // storage. Building this row with innerHTML would hand any <script> in a
    // filename straight to the parser — stored XSS with an unlocked session
    // attached. textContent treats it as text, always.
    const tr = document.createElement("tr");
    tr.dataset.fileId = file.file_id;

    const nameCell = document.createElement("td");
    const wrap = document.createElement("div");
    wrap.className = "flex items-center gap-2.5";
    const pip = document.createElement("span");
    pip.className = "pip";
    pip.title = "Sealed · AES-256-GCM";
    const name = document.createElement("span");
    name.textContent = file.name;
    name.className = "truncate";
    name.style.maxWidth = "34ch";
    name.title = file.name;
    wrap.append(pip, name);
    nameCell.appendChild(wrap);

    const sizeCell = document.createElement("td");
    sizeCell.className = "hide-sm tabnum";
    sizeCell.style.color = "var(--muted)";
    sizeCell.textContent = fmtBytes(file.size);

    const dateCell = document.createElement("td");
    dateCell.className = "hide-sm";
    dateCell.style.color = "var(--muted)";
    dateCell.textContent = fmtDate(file.created);

    const actions = document.createElement("td");
    actions.className = "text-right whitespace-nowrap";
    const dl = document.createElement("a");
    dl.className = "btn";
    dl.href = `/api/files/${encodeURIComponent(file.file_id)}/download`;
    dl.textContent = "Decrypt";
    dl.setAttribute("download", file.name);
    const del = document.createElement("button");
    del.type = "button";
    del.className = "btn btn-danger ml-2";
    del.textContent = "Shred";
    del.addEventListener("click", () => askDelete(file));
    actions.append(dl, del);

    tr.append(nameCell, sizeCell, dateCell, actions);
    return tr;
  }

  async function loadFiles() {
    try {
      const data = await api("/api/files");
      rowsEl.replaceChildren();
      data.files.forEach((f) => rowsEl.appendChild(buildRow(f)));
      loadingEl.hidden = true;
      emptyEl.hidden = data.files.length > 0;
      const total = data.files.reduce((sum, f) => sum + f.size, 0);
      summaryEl.textContent = data.files.length
        ? `${data.files.length} container${data.files.length === 1 ? "" : "s"} · ${fmtBytes(total)}`
        : "";
    } catch (err) {
      loadingEl.hidden = true;
      if (err.message !== "locked") toast(err.message, "err");
    }
  }

  // ── Shred ───────────────────────────────────────────────────────────────
  const dialog = document.getElementById("confirm-delete");
  const deleteName = document.getElementById("delete-name");
  let pendingDelete = null;

  function askDelete(file) {
    pendingDelete = file;
    deleteName.textContent = file.name;
    if (typeof dialog.showModal === "function") dialog.showModal();
    else if (window.confirm(`Shred ${file.name}?`)) runDelete();
  }

  async function runDelete() {
    const file = pendingDelete;
    pendingDelete = null;
    if (dialog.open) dialog.close();
    if (!file) return;
    try {
      await api(`/api/files/${encodeURIComponent(file.file_id)}/delete`, { method: "POST" });
      toast(`Shredded ${file.name}`, "ok");
      loadFiles();
      pollTelemetry();
    } catch (err) {
      if (err.message !== "locked") toast(err.message, "err");
    }
  }

  document.getElementById("confirm-delete-btn")?.addEventListener("click", runDelete);
  document.getElementById("cancel-delete")?.addEventListener("click", () => {
    pendingDelete = null;
    dialog.close();
  });

  // ── Upload queue ────────────────────────────────────────────────────────
  const queueEl = document.getElementById("queue");
  const queue = [];
  let working = false;

  function queueCard(file) {
    const card = document.createElement("div");
    card.className = "hud-panel px-4 py-3";

    const top = document.createElement("div");
    top.className = "flex items-center justify-between gap-3 mb-2";
    const label = document.createElement("span");
    label.className = "truncate";
    label.style.fontSize = "12px";
    label.textContent = file.name;
    label.title = file.name;
    const status = document.createElement("span");
    status.className = "hud-label tabnum whitespace-nowrap";
    status.textContent = "Queued";
    top.append(label, status);

    const track = document.createElement("div");
    track.className = "track";
    const bar = document.createElement("div");
    bar.className = "bar";
    track.appendChild(bar);

    card.append(top, track);
    queueEl.appendChild(card);
    queueEl.hidden = false;
    return { card, bar, status };
  }

  /** One part per XHR, so upload progress comes from real byte events. */
  function sendPart(uploadId, index, blob, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `/api/uploads/${encodeURIComponent(uploadId)}/part`, true);
      xhr.setRequestHeader("X-CSRFToken", CSRF);
      xhr.setRequestHeader("X-Part-Index", String(index));
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded); };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) return resolve();
        if (xhr.status === 401) { window.location.href = "/unlock"; return reject(new Error("locked")); }
        let msg = `Upload failed (${xhr.status})`;
        try { msg = JSON.parse(xhr.responseText).message || msg; } catch { /* non-JSON */ }
        reject(new Error(msg));
      };
      xhr.onerror = () => reject(new Error("Network fault during transfer"));
      xhr.onabort = () => reject(new Error("Transfer aborted"));
      xhr.send(blob);
    });
  }

  async function uploadOne(file) {
    const ui = queueCard(file);

    if (file.size > CONFIG.maxFileBytes) {
      ui.status.textContent = "Rejected · oversize";
      ui.bar.classList.add("failed");
      ui.bar.style.width = "100%";
      toast(`${file.name} exceeds the ${fmtBytes(CONFIG.maxFileBytes)} limit.`, "err");
      return;
    }

    let uploadId = null;
    try {
      ui.status.textContent = "Allocating container";
      const begin = await api("/api/uploads", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: file.name, size: file.size }),
      });
      uploadId = begin.upload_id;
      const partBytes = begin.part_bytes || CONFIG.partBytes;
      const parts = Math.max(1, Math.ceil(file.size / partBytes));
      let sent = 0;

      for (let i = 0; i < parts; i += 1) {
        const slice = file.slice(i * partBytes, Math.min((i + 1) * partBytes, file.size));
        // eslint-disable-next-line no-await-in-loop -- parts must arrive in order
        await sendPart(uploadId, i, slice, (loaded) => {
          const pct = file.size ? Math.min(99, ((sent + loaded) / file.size) * 100) : 99;
          ui.bar.style.width = `${pct}%`;
          ui.status.textContent = `Encrypting ${pct.toFixed(0)}%`;
        });
        sent += slice.size;
      }

      ui.status.textContent = "Sealing";
      await api(`/api/uploads/${encodeURIComponent(uploadId)}/finish`, { method: "POST" });

      ui.bar.style.width = "100%";
      ui.bar.classList.add("done");
      ui.status.textContent = "Sealed";
      toast(`Encrypted ${file.name}`, "ok");
      setTimeout(() => {
        ui.card.remove();
        if (!queueEl.children.length) queueEl.hidden = true;
      }, 2200);
    } catch (err) {
      ui.bar.style.width = "100%";
      ui.bar.classList.add("failed");
      ui.status.textContent = "Failed";
      if (err.message !== "locked") toast(`${file.name}: ${err.message}`, "err");
      if (uploadId) {
        api(`/api/uploads/${encodeURIComponent(uploadId)}/abort`, { method: "POST" }).catch(() => {});
      }
    }
  }

  async function drain() {
    if (working) return;
    working = true;
    while (queue.length) {
      // Sequential by design: each upload holds an open encryptor and file
      // handle on the server, and ordering within a file is mandatory.
      // eslint-disable-next-line no-await-in-loop
      await uploadOne(queue.shift());
    }
    working = false;
    loadFiles();
    pollTelemetry();
  }

  function enqueue(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    files.forEach((f) => queue.push(f));
    drain();
  }

  // ── Drag and drop ───────────────────────────────────────────────────────
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("file-input");

  document.getElementById("browse")?.addEventListener("click", () => fileInput.click());
  fileInput?.addEventListener("change", () => {
    enqueue(fileInput.files);
    fileInput.value = "";
  });

  dropzone?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
  });

  let dragDepth = 0;
  ["dragenter", "dragover", "dragleave", "drop"].forEach((evt) =>
    dropzone?.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); })
  );
  dropzone?.addEventListener("dragenter", () => {
    dragDepth += 1;
    dropzone.classList.add("is-active");
  });
  dropzone?.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) dropzone.classList.remove("is-active");
  });
  dropzone?.addEventListener("drop", (e) => {
    dragDepth = 0;
    dropzone.classList.remove("is-active");
    enqueue(e.dataTransfer?.files);
  });

  // A file dropped outside the target would make the browser navigate away
  // and open it — an unpleasant surprise with a vault unlocked.
  ["dragover", "drop"].forEach((evt) =>
    window.addEventListener(evt, (e) => { if (e.target !== dropzone) e.preventDefault(); })
  );

  // ── Idle countdown ──────────────────────────────────────────────────────
  // Mirrors the server's timer. The server is the authority; this is a
  // display, so that the lock is never a surprise mid-task.
  const countdownEl = document.getElementById("idle-countdown");
  let lastActivity = Date.now();
  ["click", "keydown", "mousemove", "touchstart"].forEach((evt) =>
    window.addEventListener(evt, () => { lastActivity = Date.now(); }, { passive: true })
  );

  setInterval(() => {
    if (!countdownEl) return;
    const left = Math.max(0, CONFIG.idleTimeout - Math.floor((Date.now() - lastActivity) / 1000));
    const m = String(Math.floor(left / 60)).padStart(2, "0");
    const s = String(left % 60).padStart(2, "0");
    countdownEl.textContent = `${m}:${s}`;
    if (left === 0) window.location.href = "/unlock";
  }, 1000);

  window.addEventListener("beforeunload", (e) => {
    if (working || queue.length) { e.preventDefault(); e.returnValue = ""; }
  });

  loadFiles();
})();

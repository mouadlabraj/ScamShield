(function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const SAMPLES = [
    "URGENT: your bank account has been suspended. Verify your account within 24 hours and send the OTP code via http://cih-secure-login.xyz/verify",
    "Congratulations! You won an iPhone. Pay 30 MAD delivery fee here: bit.ly/3xYzPrize",
    "Your package is on hold. A 12 MAD processing fee is required: http://192.168.4.20/amana/pay"
  ];
  const URL_RE = /(?:https?:\/\/|www\.)[^\s<>"'،]+|\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:com|net|org|ma|info|xyz|top|click|link|live|online|site|ru|tk|cc|co|me|app|shop|icu|buzz)\b(?:\/[^\s<>"'،]*)?/gi;

  function findKeywords(text) {
    const lower = text.toLowerCase(), hits = [], ranges = [];
    RULES.keywords.forEach((r) => {
      let found = null;
      r.patterns.forEach((p) => {
        const n = p.toLowerCase();
        let i = lower.indexOf(n);
        while (i !== -1) { ranges.push([i, i + n.length, r.tone]); found = found || p; i = lower.indexOf(n, i + n.length); }
      });
      if (found) hits.push({ rule: r, sample: found });
    });
    return { hits, ranges };
  }

  function analyzeUrl(raw) {
    const flags = [];
    let u;
    try { u = new URL(/^https?:\/\//i.test(raw) ? raw : "https://" + raw); } catch (e) { return { raw, flags }; }
    const host = u.hostname.toLowerCase();
    const add = (weight, why) => flags.push({ weight, why });
    if (/^http:\/\//i.test(raw)) add(12, "The link uses HTTP without encryption (not HTTPS).");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add(30, "The link uses an IP address instead of a domain name.");
    if (RULES.shorteners.includes(host)) add(20, "Shortened link that hides the real destination.");
    if (host.includes("xn--")) add(25, "The domain contains Punycode and may imitate a known site with look-alike characters.");
    if (raw.includes("@")) add(20, "The link contains @, which can hide the real destination.");
    if (host.split(".").length >= 5) add(10, "Unusually many subdomains.");
    if ((host.match(/-/g) || []).length >= 3) add(10, "The domain contains many hyphens.");
    const tld = host.split(".").pop();
    if (RULES.badTlds.includes(tld)) add(15, "The ." + tld + " extension is often used by scam sites.");
    RULES.brands.forEach((b) => {
      const official = b.domains.some((d) => host === d || host.endsWith("." + d));
      if (host.includes(b.name) && !official) add(35, "The name \"" + b.name + "\" appears in the link but this is not the official site (look-alike domain).");
    });
    if (raw.length > 100) add(5, "Very long link.");
    return { raw, host, flags };
  }

  function buildHighlight(text, ranges) {
    ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    let out = "", pos = 0;
    ranges.forEach(([s, e, tone]) => {
      if (s < pos) return;
      out += esc(text.slice(pos, s)) + '<mark class="' + tone + '">' + esc(text.slice(s, e)) + "</mark>";
      pos = e;
    });
    return out + esc(text.slice(pos));
  }

  function analyze() {
    const text = $("msg").value.trim();
    if (!text) { $("msg").focus(); return; }
    const kw = findKeywords(text);
    const ranges = kw.ranges.slice();
    const reasons = [];
    let score = 0;

    kw.hits.forEach(({ rule, sample }) => {
      score += rule.weight;
      reasons.push({ tone: rule.tone, tag: rule.label, text: rule.why + " (found: \"" + sample + "\")" });
    });

    let m; URL_RE.lastIndex = 0;
    const urls = [];
    while ((m = URL_RE.exec(text))) { urls.push(m[0]); ranges.push([m.index, m.index + m[0].length, "url"]); }
    urls.forEach((u) => {
      const r = analyzeUrl(u);
      r.flags.forEach((f) => { score += f.weight; reasons.push({ tone: "url", tag: "Link · " + (r.host || u), text: f.why }); });
    });

    const cats = kw.hits.map((h) => h.rule.cat);
    if (cats.includes("urgency") && (cats.includes("credentials") || cats.includes("account"))) {
      score += 10; reasons.push({ tone: "hi", tag: "Combination", text: "Urgency combined with a data request or account threat: a typical phishing pattern." });
    }
    if (urls.length && kw.hits.length) { score += 10; reasons.push({ tone: "hi", tag: "Combination", text: "Suspicious wording together with a link." }); }
    if ((text.match(/!/g) || []).length >= 3) { score += 5; reasons.push({ tone: "mid", tag: "Style", text: "Many exclamation marks." }); }

    score = Math.min(100, score);
    const level = score < 25 ? "low" : score < 55 ? "mid" : "high";
    const V = {
      low: ["Low Risk", "No strong red flags found, but stay careful and never share sensitive data."],
      mid: ["Suspicious", "Do not click any link or reply until you verify the sender through their official channel."],
      high: ["High Risk", "Very likely a scam. Do not click, do not reply, and never share an OTP or password. Delete the message and report it."]
    }[level];

    $("empty").hidden = true; $("res").hidden = false;
    $("res").className = "v-" + level;
    $("sc").textContent = score;
    const bar = $("bar");
    bar.style.width = score + "%";
    bar.style.background = level === "low" ? "var(--ok)" : level === "mid" ? "var(--mid)" : "var(--hi)";
    $("verdict").textContent = V[0]; $("advice").textContent = V[1];
    $("hl").innerHTML = buildHighlight(text, ranges);
    $("why").innerHTML = reasons.length
      ? reasons.map((r) => '<li class="' + r.tone + '"><b>' + esc(r.tag) + "</b>" + esc(r.text) + "</li>").join("")
      : "<li>No clear red flags found in this text.</li>";
  }

  $("go").addEventListener("click", analyze);
  $("msg").addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") analyze(); });
  $("clear").addEventListener("click", () => { $("msg").value = ""; $("res").hidden = true; $("empty").hidden = false; $("msg").focus(); });
  document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => { $("msg").value = SAMPLES[+c.dataset.s]; analyze(); }));
})();

const DEFAULT_STATE = {
  scans: [],
  lastScan: null
};

const TRACKER_PATTERNS = [
  /google-analytics/i,
  /googletagmanager/i,
  /doubleclick/i,
  /googleadservices/i,
  /adservice/i,
  /facebook\.com/i,
  /connect\.facebook\.net/i,
  /cdn\.facebook\.com/i,
  /tiktok\.com/i,
  /analytics\.tiktok\.com/i,
  /snapchat\.com/i,
  /twitter\.com/i,
  /x\.com/i,
  /linkedin\.com/i,
  /hotjar/i,
  /mixpanel/i,
  /segment/i,
  /amplitude/i,
  /fullstory/i,
  /clarity\.ms/i,
  /optimizely/i,
  /intercom/i,
  /hubspot/i,
  /pardot/i,
  /matomo/i,
  /statcounter/i,
  /scorecardresearch/i,
  /criteo/i,
  /taboola/i,
  /outbrain/i,
  /adsystem/i,
  /rubiconproject/i,
  /openx/i,
  /pubmatic/i,
  /googlesyndication/i,
  /gstatic\.com\/(recaptcha|ads|analytics)/i,
  /fingerprintjs/i,
  /fpjs/i,
  /fonts\.googleapis\.com/i
];

const SUSPICIOUS_SCRIPT_PATTERNS = [
  /fingerprint/i,
  /canvas/i,
  /webgl/i,
  /audio/i,
  /webdriver/i,
  /puppeteer/i,
  /selenium/i,
  /playwright/i,
  /anti-?bot/i,
  /bot-detect/i
];

const els = {
  badge: document.getElementById("badge"),
  score: document.getElementById("score"),
  scoreHint: document.getElementById("scoreHint"),
  trackerCount: document.getElementById("trackerCount"),
  trackerHint: document.getElementById("trackerHint"),
  thirdPartyCount: document.getElementById("thirdPartyCount"),
  thirdPartyHint: document.getElementById("thirdPartyHint"),
  scan: document.getElementById("scan"),
  copy: document.getElementById("copy"),
  timestamp: document.getElementById("timestamp"),
  summary: document.getElementById("summary"),
  chips: document.getElementById("chips"),
  findingsList: document.getElementById("findingsList"),
  fpList: document.getElementById("fpList"),
  rawData: document.getElementById("rawData"),
  error: document.getElementById("error")
};

let lastReport = null;

function setError(message = "") {
  els.error.textContent = message;
}

function fmtTime(value) {
  if (!value) return "No scan yet";
  try {
    return new Date(value).toLocaleString();
  } catch {
    return String(value);
  }
}

function exposureLevel(score) {
  if (score >= 70) return "High";
  if (score >= 40) return "Medium";
  return "Low";
}

function scoreBadgeClass(score) {
  if (score >= 70) return "bad";
  if (score >= 40) return "warn";
  return "good";
}

function chip(label, kind = "") {
  const el = document.createElement("span");
  el.className = `chip ${kind}`.trim();
  el.textContent = label;
  return el;
}

function li(text) {
  const item = document.createElement("li");
  item.textContent = text;
  return item;
}

function unique(arr) {
  return [...new Set(arr)];
}

function domainFromUrl(value) {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isThirdParty(hostname, siteHostname) {
  if (!hostname || !siteHostname) return false;
  return hostname !== siteHostname && !hostname.endsWith(`.${siteHostname}`) && !siteHostname.endsWith(`.${hostname}`);
}

function countMatches(items, patterns) {
  let hits = 0;
  const labels = [];
  for (const item of items) {
    const text = String(item || "");
    for (const pattern of patterns) {
      if (pattern.test(text)) {
        hits++;
        labels.push(text);
        break;
      }
    }
  }
  return { hits, labels };
}

function scoreAndSummarize(report) {
  let score = 0;
  const findings = [];

  const thirdPartyPenalty = Math.min(28, report.thirdPartyOrigins.length * 4);
  const trackerPenalty = Math.min(35, report.trackerDomains.length * 7);
  const fingerprintPenalty =
    (report.canvasAvailable ? 4 : 0) +
    (report.webglAvailable ? 5 : 0) +
    (report.audioContextAvailable ? 5 : 0) +
    (report.permissionsAvailable ? 2 : 0) +
    (report.geolocationAvailable ? 3 : 0) +
    (report.mediaDevicesAvailable ? 3 : 0) +
    (report.hardwareConcurrency ? 2 : 0) +
    (report.deviceMemory ? 2 : 0) +
    (report.pluginsLength > 0 ? 2 : 0) +
    (report.mimeTypesLength > 0 ? 1 : 0);

  const storagePenalty =
    (report.cookiesEnabled ? 3 : 0) +
    (report.cookieCount > 0 ? 4 : 0) +
    (report.localStorageBytes > 0 ? 3 : 0) +
    (report.sessionStorageBytes > 0 ? 2 : 0) +
    (report.indexedDBAvailable ? 2 : 0);

  const contextPenalty = [
    report.isSecureContext ? 0 : 8,
    report.doNotTrack === "1" ? -4 : 0,
    report.hasFingerprintingScript ? 7 : 0,
    report.hasAntiBotScript ? 3 : 0
  ].reduce((a, b) => a + b, 0);

  score = Math.min(
    100,
    thirdPartyPenalty +
    trackerPenalty +
    fingerprintPenalty +
    storagePenalty +
    contextPenalty
  );

  if (report.trackerDomains.length) findings.push(`${report.trackerDomains.length} tracker domain(s) detected.`);
  if (report.thirdPartyOrigins.length) findings.push(`${report.thirdPartyOrigins.length} unique third-party origin(s).`);
  if (report.hasFingerprintingScript) findings.push("Potential fingerprinting library or script detected.");
  if (report.cookieCount > 0) findings.push(`${report.cookieCount} cookie(s) visible from the page context.`);
  if (report.localStorageBytes > 0) findings.push(`localStorage contains about ${report.localStorageBytes} bytes.`);
  if (report.sessionStorageBytes > 0) findings.push(`sessionStorage contains about ${report.sessionStorageBytes} bytes.`);
  if (!report.isSecureContext) findings.push("The page is not in a secure context.");
  if (!findings.length) findings.push("No major exposure signals detected in the scanned page context.");

  const level = exposureLevel(score);
  const summary = `Exposure level: ${level}. ${report.trackerDomains.length ? "Trackers were found." : "No obvious tracker domains were found."} ${report.thirdPartyOrigins.length ? "The page loads third-party resources." : "The page loads little or no third-party content."}`;

  return { score, findings, summary, level };
}

function formatShortList(values) {
  return Array.isArray(values) ? values.filter(Boolean).slice(0, 4).join(", ") : "";
}

function render(report) {
  lastReport = report;
  const { score, findings, summary, level } = scoreAndSummarize(report);

  els.score.textContent = `${score}/100`;
  els.scoreHint.textContent = `${level} privacy exposure`;
  els.score.className = `metric-value ${scoreBadgeClass(score)}`;

  els.trackerCount.textContent = String(report.trackerDomains.length);
  els.trackerHint.textContent = report.trackerDomains.length ? "Tracker-like domains matched." : "No tracker domains matched.";

  els.thirdPartyCount.textContent = String(report.thirdPartyOrigins.length);
  els.thirdPartyHint.textContent = report.thirdPartyOrigins.length ? "External origins loaded." : "No third-party origins detected.";

  els.badge.textContent = level;
  els.badge.style.background =
    score >= 70 ? "rgba(239, 68, 68, 0.12)" :
    score >= 40 ? "rgba(245, 158, 11, 0.12)" :
    "rgba(34, 197, 94, 0.12)";
  els.badge.style.color =
    score >= 70 ? "#fca5a5" :
    score >= 40 ? "#fcd34d" :
    "#86efac";

  els.timestamp.textContent = fmtTime(report.scannedAt);
  els.summary.textContent = summary;
  els.summary.classList.remove("empty");

  const trackerChip = report.trackerDomains.length
    ? chip(`${report.trackerDomains.length} tracker(s)`, "bad")
    : chip("No tracker hits", "good");

  const thirdPartyChip = report.thirdPartyOrigins.length
    ? chip(`${report.thirdPartyOrigins.length} third-party origins`, "warn")
    : chip("No external origins", "good");

  const securityChip = chip(report.isSecureContext ? "Secure context" : "Insecure context", report.isSecureContext ? "good" : "bad");
  const storageChip = chip(
    `Cookies ${report.cookiesEnabled ? "on" : "off"}`,
    report.cookiesEnabled ? "warn" : "good"
  );

  els.chips.replaceChildren(
    chip(`Site: ${report.siteHostname || "unknown"}`),
    chip(`Resources: ${report.resourceCount}`),
    trackerChip,
    thirdPartyChip,
    securityChip,
    storageChip
  );

  els.findingsList.replaceChildren(...findings.slice(0, 10).map(li));

  els.fpList.replaceChildren(
    li(`Geolocation API: ${report.geolocationAvailable ? "yes" : "no"} (${report.geolocationPermission || "unknown"})`),
    li(`WebRTC API: ${report.webRtcAvailable ? "yes" : "no"}`),
    li(`Canvas: ${report.canvasAvailable ? "yes" : "no"}`),
    li(`WebGL: ${report.webglAvailable ? "yes" : "no"}`),
    li(`AudioContext: ${report.audioContextAvailable ? "yes" : "no"}`),
    li(`Permissions API: ${report.permissionsAvailable ? "yes" : "no"}`),
    li(`Hardware cores: ${report.hardwareConcurrency ?? "n/a"}`),
    li(`Device memory: ${report.deviceMemory ?? "n/a"} GB`),
    li(`Languages: ${formatShortList(report.languages) || "unknown"}`),
    li(`Timezone: ${report.timezone || "unknown"}`)
  );

  els.rawData.textContent = JSON.stringify(report, null, 2);
  els.copy.disabled = false;
}

function normalizeOrigin(value) {
  try {
    return new URL(value).origin;
  } catch {
    return "";
  }
}

async function collectScan() {
  setError("");
  els.scan.disabled = true;
  els.scan.textContent = "Scanning...";
  els.badge.textContent = "Working";

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) throw new Error("No active tab found.");

    const injection = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: async () => {
        const siteOrigin = location.origin;
        const siteHostname = location.hostname.toLowerCase();

        const safeQueryPermission = async (name) => {
          try {
            if (!navigator.permissions?.query) return "unsupported";
            const result = await navigator.permissions.query({ name });
            return result.state;
          } catch {
            return "unsupported";
          }
        };

        const resourceEntries = performance.getEntriesByType?.("resource") || [];
        const resourceUrls = resourceEntries.map(entry => entry.name).filter(Boolean);
        const scriptSrcs = Array.from(document.scripts || []).map(script => script.src).filter(Boolean);

        const allUrls = [...resourceUrls, ...scriptSrcs];
        const parsed = allUrls
          .map((value) => {
            try { return new URL(value); } catch { return null; }
          })
          .filter(Boolean);

        const thirdPartyOrigins = [...new Set(
          parsed
            .filter((url) => url.origin !== siteOrigin)
            .map((url) => url.origin)
        )];

        const thirdPartyHosts = [...new Set(
          parsed
            .filter((url) => url.hostname.toLowerCase() !== siteHostname && !url.hostname.toLowerCase().endsWith(`.${siteHostname}`))
            .map((url) => url.hostname.toLowerCase())
        )];

        const trackerDomains = [...new Set(
          thirdPartyHosts.filter((host) =>
            [
              /google-analytics/i,
              /googletagmanager/i,
              /doubleclick/i,
              /googleadservices/i,
              /adservice/i,
              /facebook/i,
              /tiktok/i,
              /hotjar/i,
              /mixpanel/i,
              /segment/i,
              /amplitude/i,
              /fullstory/i,
              /clarity/i,
              /optimizely/i,
              /intercom/i,
              /hubspot/i,
              /matomo/i,
              /statcounter/i,
              /scorecardresearch/i,
              /criteo/i,
              /taboola/i,
              /outbrain/i,
              /pubmatic/i,
              /openx/i,
              /fingerprintjs/i,
              /fpjs/i,
              /fonts\.googleapis\.com/i
            ].some((rx) => rx.test(host))
          )
        )];

        const scriptText = Array.from(document.scripts || [])
          .map(script => `${script.src || ""} ${script.textContent || ""}`.slice(0, 4000))
          .join("\n");

        const hasFingerprintingScript = /fingerprint/i.test(scriptText) || /fingerprintjs|fpjs/i.test(scriptText);
        const hasAntiBotScript = /webdriver|puppeteer|selenium|playwright|anti-?bot|bot-detect/i.test(scriptText);

        const canvas = document.createElement("canvas");
        const canvasAvailable = !!canvas.getContext?.("2d");

        const webglAvailable = (() => {
          try {
            const gl = canvas.getContext?.("webgl") || canvas.getContext?.("experimental-webgl");
            return !!gl;
          } catch {
            return false;
          }
        })();

        const audioContextAvailable = typeof window.AudioContext !== "undefined" || typeof window.webkitAudioContext !== "undefined";
        const permissionsAvailable = !!navigator.permissions;
        const geolocationAvailable = "geolocation" in navigator;
        const webRtcAvailable = typeof window.RTCPeerConnection !== "undefined" || typeof window.webkitRTCPeerConnection !== "undefined";
        const mediaDevicesAvailable = !!navigator.mediaDevices;
        const indexedDBAvailable = !!window.indexedDB;

        let localStorageBytes = 0;
        let sessionStorageBytes = 0;
        try {
          localStorageBytes = Object.keys(localStorage).reduce((sum, key) => sum + key.length + String(localStorage.getItem(key) ?? "").length, 0);
        } catch {}
        try {
          sessionStorageBytes = Object.keys(sessionStorage).reduce((sum, key) => sum + key.length + String(sessionStorage.getItem(key) ?? "").length, 0);
        } catch {}

        let cookieCount = 0;
        try {
          cookieCount = document.cookie ? document.cookie.split(";").filter(Boolean).length : 0;
        } catch {}

        const report = {
          scannedAt: new Date().toISOString(),
          pageTitle: document.title || "",
          pageUrl: location.href,
          siteOrigin,
          siteHostname,
          resourceCount: resourceEntries.length,
          scriptCount: document.scripts?.length || 0,
          thirdPartyOrigins,
          thirdPartyHosts,
          trackerDomains,
          hasFingerprintingScript,
          hasAntiBotScript,
          geolocationAvailable,
          geolocationPermission: await safeQueryPermission("geolocation"),
          webRtcAvailable,
          mediaDevicesAvailable,
          canvasAvailable,
          webglAvailable,
          audioContextAvailable,
          permissionsAvailable,
          indexedDBAvailable,
          isSecureContext: !!window.isSecureContext,
          cookiesEnabled: !!navigator.cookieEnabled,
          cookieCount,
          localStorageBytes,
          sessionStorageBytes,
          doNotTrack: navigator.doNotTrack ?? null,
          languages: Array.isArray(navigator.languages) ? navigator.languages : [],
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
          platform: navigator.platform || "",
          hardwareConcurrency: typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : null,
          deviceMemory: typeof navigator.deviceMemory === "number" ? navigator.deviceMemory : null,
          maxTouchPoints: typeof navigator.maxTouchPoints === "number" ? navigator.maxTouchPoints : null,
          userAgent: navigator.userAgent || ""
        };

        return report;
      }
    });

    const report = injection?.[0]?.result;
    if (!report) throw new Error("No report returned from the page.");

    render(report);
    await chrome.runtime.sendMessage({ type: "save-scan", payload: report });
  } catch (error) {
    setError(error?.message || "Scan failed.");
    els.badge.textContent = "Error";
  } finally {
    els.scan.disabled = false;
    els.scan.textContent = "Scan active tab";
  }
}

async function copyReport() {
  if (!lastReport) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(lastReport, null, 2));
    els.copy.textContent = "Copied";
    setTimeout(() => {
      els.copy.textContent = "Copy report";
    }, 1200);
  } catch {
    setError("Clipboard access failed.");
  }
}

async function loadLastScan() {
  const state = await chrome.storage.local.get(DEFAULT_STATE);
  if (state.lastScan) render(state.lastScan);
}

els.scan.addEventListener("click", collectScan);
els.copy.addEventListener("click", copyReport);

loadLastScan().catch(() => {});

const DEFAULT_STATE = {
  scans: [],
  lastScan: null
};

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get(DEFAULT_STATE, (state) => {
    const err = chrome.runtime.lastError;
    if (err) {
      console.warn("Ghost Mode Auditor storage init failed:", err.message);
      return;
    }

    chrome.storage.local.set({
      scans: Array.isArray(state.scans) ? state.scans : [],
      lastScan: state.lastScan ?? null
    });
  });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "save-scan") return;

  chrome.storage.local.get(DEFAULT_STATE, (state) => {
    const scans = Array.isArray(state.scans) ? state.scans : [];
    const nextScans = [message.payload, ...scans].slice(0, 25);

    chrome.storage.local.set(
      {
        scans: nextScans,
        lastScan: message.payload
      },
      () => {
        const err = chrome.runtime.lastError;
        sendResponse({ ok: !err, error: err?.message || null });
      }
    );
  });

  return true;
});

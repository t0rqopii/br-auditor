# Architecture

## Overview

Ghost Mode Auditor v2 is a Manifest V3 extension with a lightweight front end and a page-level audit function.

## Components

### 1) Popup UI
The popup is the user-facing dashboard. It displays:
- privacy risk score,
- tracker count,
- third-party origin count,
- findings,
- fingerprint surface,
- raw JSON report.

### 2) Page audit function
The scan runs inside the active tab using `chrome.scripting.executeScript`.

It reads:
- `performance.getEntriesByType("resource")`,
- `document.scripts`,
- `document.cookie`,
- storage usage,
- browser APIs exposed to the page,
- browser environment hints.

### 3) Background service worker
The service worker:
- initializes storage on install,
- stores the latest scan,
- keeps a small history of recent scans.

## Data flow

```text
User opens popup
→ clicks Scan active tab
→ popup injects audit function
→ audit function returns report
→ popup computes score and renders UI
→ background worker persists the report
```

## Heuristic scoring

The score is built from page-specific indicators:
- number of third-party origins,
- tracker matches,
- fingerprinting-related scripts,
- cookies and storage,
- secure context,
- browser fingerprint surface.

This is intentionally heuristic. The goal is to estimate exposure, not to claim certainty.

## Storage schema

```json
{
  "lastScan": { "...": "most recent report" },
  "scans": [ "up to 25 recent reports" ]
}
```

## Design choices

- No build step.
- No framework dependency.
- Single-folder deployment.
- Friendly for GitHub submission and unpacked Chrome loading.

## Possible next upgrades

- per-domain comparison charts,
- export to CSV/PDF,
- a tracker database with categories,
- recommendation engine for reducing exposure,
- site-by-site history view.

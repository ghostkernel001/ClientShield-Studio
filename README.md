# ClientShield Studio

**Client-Side PII Sanitization & Redaction • PromptWars x NIAT_Pune**

ClientShield Studio is a 100% client-side, browser-based PII detection, validation, and redaction workspace built in pure HTML, CSS, and JavaScript — with zero backend server and zero external network/API requests (`Content-Security-Policy: connect-src 'none'`).

## Key Features

- **100% Client-Side Privacy**: All detection, validation, redaction, file reading, and exports run exclusively in browser memory with zero network transmission.
- **6 PII Detectors with Strict Validation**:
  - **Emails** (structural validation without capturing trailing sentence punctuation)
  - **Phone Numbers** (Indian `+91` / 10-digit mobile and international formats with digit-boundary lookarounds)
  - **IP Addresses** (IPv4 & RFC 4291 IPv6 including compressed `::` and IPv4-mapped notations)
  - **Indian PAN** (`[A-Z]{5}[0-9]{4}[A-Z]`, e.g., `ABCDE1234F`)
  - **Indian Aadhaar** (12-digit format avoiding leading `0`/`1`, protected against 16-digit decoy slicing)
  - **Credit Card Numbers** (13–19 digits with mandatory **Luhn mod-10** validation so random 16-digit reference IDs are ignored)
- **Accurate Overlapping-Match Resolution**: Prefers longer containing spans (e.g., `EMAIL` over embedded PAN/phone, `IPv6` over embedded IPv4) and breaks ties deterministically by specificity.
- **3 Live-Switchable Redaction Modes**:
  - **Full Mask**: `[REDACTED]`
  - **Partial Mask**: Minimal context preserved (`j***@domain.com`, `XXXX-XXXX-XXXX-0366`, `XXXXXX234F`, `XXXX XXXX 0123`, `+91 XXXXX X3210`, `192.168.XXX.XXX`)
  - **Consistent Pseudonymization**: Canonical identity mapping (`EMAIL_01`, `CARD_01`, `PHONE_01`, `PAN_01`, `AADHAAR_01`, `IP_01`)
- **Dual Theme System**: Security Dark Mode (`#0B1120`, default) and Clean Privacy Light Mode (`#F8FAFC`) with `localStorage` persistence.
- **Local File Upload & Export**: Upload `.txt` / `.csv` files via `FileReader`, download sanitized output as `<name>_sanitized.<ext>` via `Blob` + `URL.createObjectURL`, inspect exact spans in the audit table, and export `prompt-log.md`.

## Quick Start

1. Open `index.html` directly in any modern browser (no build step or server required).
2. Click **Start Redaction Studio** (or **Try With Sample Log**) to begin sanitizing text or `.txt`/`.csv` files locally.
3. Watch `video/ClientShield-Studio-Summary.mp4` (1280×720 HD narrated summary video) or open `video/overview-video.html` in a browser for the interactive animated walkthrough.
4. Open `tests/test-runner.html` in a browser (or run `node tests/test-engine.js`) to run the automated test suite.

## Project Structure

```text
├── index.html                           # Landing overview, Quick-Start modal, and Redaction Studio UI
├── styles.css                           # Security Dark & Clean Privacy Light CSS variable theme system
├── js/
│   ├── theme.js                         # Dual theme manager with localStorage persistence
│   ├── validators.js                    # Luhn, PAN, Aadhaar, Email, Phone, IPv4/IPv6 validators
│   ├── detector.js                      # Multi-pattern detection & deterministic overlap resolver
│   ├── redactor.js                      # Full Mask, Partial Mask, and Consistent Pseudonymization engine
│   ├── io-helpers.js                    # Local .txt/.csv FileReader/Blob helpers & Markdown exporter
│   └── app.js                           # Reactive client-side UI controller
├── video/
│   ├── ClientShield-Studio-Summary.mp4  # 1280x720 HD narrated project summary video (H.264 / AAC)
│   └── overview-video.html              # Interactive animated explainer video player & local .webm exporter
└── tests/
    ├── test-runner.html                 # Zero-dependency browser test suite
    └── test-engine.js                   # Node.js test suite
```

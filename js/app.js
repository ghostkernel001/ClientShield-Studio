/**
 * app.js
 * Reactive client-side UI controller for ClientShield Studio.
 * Client-Side PII Sanitization & Redaction • PromptWars x NIAT_Pune
 * Zero network calls — all detection, redaction, file I/O, theme switching,
 * and Markdown export execute locally in browser memory.
 */
(function () {
  'use strict';

  const { Redactor, Detector, IOHelpers, ThemeManager } = window.PIISanitizer;

  const SAMPLE_TEXT = [
    'Customer Onboarding Ticket #4821',
    '--------------------------------',
    'Primary Contact: john.doe@example.com (backup: JOHN.DOE@example.com, priya.sharma@acme.co.in)',
    'Indian Mobile: +91 98765 43210 | Alternate: 9876543210 | US Office: +1 (415) 555-2671 | UK: +44 20 7946 0958',
    'KYC Details: PAN ABCDE1234F (verified twice: ABCDE1234F) | Aadhaar: 2345 6789 0123 and 2345-6789-0123',
    'Invalid Aadhaar (should NOT match): 0123 4567 8901 and 1234-5678-9012',
    'Payment Card (Luhn valid): 4532-0151-1283-0366 (same card: 4532 0151 1283 0366)',
    'Order Ref ID (16-digit non-Luhn decoy, should NOT match): 1234 5678 9012 3456, 1234-5678-9012-3456, and 9999888877776666',
    'Client IPs: 192.168.1.45, 2001:0db8:85a3::8a2e:0370:7334, and IPv4-mapped ::ffff:192.0.2.128',
    'Overlap Test: email containing PAN-like local part ABCDE1234F@company.org'
  ].join('\n');

  const PROMPT_LOG_ENTRIES = [
    {
      title: 'Step 1 — Client-Side Detection Engine & Three Redaction Modes',
      timestamp: 'Hackathon Step 1',
      prompt:
        'Build a 100% client-side, browser-based PII Sanitization & Redaction web tool (HTML, CSS, JavaScript — zero backend and zero external network requests) with Emails, Indian/Intl Phones, IPv4/IPv6, Indian PAN, Indian Aadhaar (avoiding leading 0/1), Luhn-validated Credit Cards, overlapping match resolution, and Full/Partial/Consistent Pseudonymization modes.',
      notes: 'Implemented validators.js, detector.js, redactor.js, and client-side test suites.'
    },
    {
      title: 'Step 2 — Local .txt/.csv File Upload, Sanitized Download & Prompt Log Export',
      timestamp: 'Hackathon Step 2',
      prompt:
        'Add .txt and .csv local file upload via FileReader remembering the filename (<name>_sanitized.<ext>), Download Output via Blob + URL.createObjectURL, and prompt-log.md Markdown export.',
      notes: 'Implemented io-helpers.js and reactive file upload/download workflows.'
    },
    {
      title: 'Step 3 — Dual Color Palette System & Dark / Light Mode Toggle',
      timestamp: 'Hackathon Step 3',
      prompt:
        'Apply Security Dark Mode (#0B1120 default) and Clean Privacy Light Mode (#F8FAFC) CSS custom properties, semantic PII category colors, and a persisted Dark / Light mode toggle button in the top header.',
      notes: 'Implemented theme.js and dual CSS custom property system.'
    },
    {
      title: 'Step 4 — Landing Overview & Quick-Start Popup Modal',
      timestamp: 'Hackathon Step 4',
      prompt:
        'Open with a clean Landing Overview section (hero + 4 how-it-helps cards + Start ClientShield Studio / Start With Sample Noisy Log buttons) and a Quick-Start modal summarizing the 3-step workflow and privacy guarantee, plus a "How It Helps" button in the top bar.',
      notes: 'Added landing hero, 4 benefit cards, accessible Quick-Start modal, and seamless studio transitions.'
    },
    {
      title: 'Step 5 — ClientShield Studio Branding',
      timestamp: 'Hackathon Step 5',
      prompt:
        'Rename the application across all headings, titles, modal copy, and localStorage keys to "ClientShield Studio" (with tagline "Client-Side PII Sanitization & Redaction • PromptWars x NIAT_Pune").',
      notes: 'Updated branding, tagline, modal copy, Markdown export header, and clientshield_studio_theme_v1 storage key.'
    }
  ];

  const TYPE_LABELS = {
    EMAIL: 'Email',
    PHONE: 'Phone',
    IP: 'IP',
    PAN: 'PAN',
    AADHAAR: 'Aadhaar',
    CREDIT_CARD: 'Credit Card'
  };

  // Landing & Modal DOM references
  const landingViewEl = document.getElementById('landing-view');
  const studioViewEl = document.getElementById('studio-view');
  const btnBrandHome = document.getElementById('btn-brand-home');
  const btnBackOverview = document.getElementById('btn-back-overview');
  const btnStartStudio = document.getElementById('btn-start-studio');
  const btnStartSample = document.getElementById('btn-start-sample');
  const btnHowItHelps = document.getElementById('btn-how-it-helps');
  const quickstartModalEl = document.getElementById('quickstart-modal');
  const btnModalClose = document.getElementById('btn-modal-close');
  const btnModalSample = document.getElementById('btn-modal-sample');
  const btnModalBlank = document.getElementById('btn-modal-blank');

  // Studio DOM references
  const inputEl = document.getElementById('input-text');
  const inputStatsEl = document.getElementById('input-stats');
  const fileUploadEl = document.getElementById('file-upload');
  const fileBadgeEl = document.getElementById('file-badge');
  const uploadStatusEl = document.getElementById('upload-status');
  const outputHighlightedEl = document.getElementById('output-highlighted');
  const outputPlainEl = document.getElementById('output-plain');
  const btnSample = document.getElementById('btn-sample');
  const btnClear = document.getElementById('btn-clear');
  const btnCopy = document.getElementById('btn-copy');
  const btnDownload = document.getElementById('btn-download');
  const btnExportPromptLog = document.getElementById('btn-export-prompt-log');
  const tabHighlighted = document.getElementById('tab-highlighted');
  const tabPlain = document.getElementById('tab-plain');
  const totalCountPill = document.getElementById('total-count-pill');
  const uniqueCountEl = document.getElementById('unique-count');
  const luhnNoticeEl = document.getElementById('luhn-notice');
  const auditTbody = document.getElementById('audit-tbody');
  const modeRadios = document.querySelectorAll('input[name="redaction-mode"]');
  const filterCheckboxes = document.querySelectorAll('#detector-filters input[type="checkbox"]');

  // Theme Toggle DOM references
  const btnThemeToggle = document.getElementById('btn-theme-toggle');
  const themeToggleLabelEl = document.getElementById('theme-toggle-label');
  const themeIconSunEl = document.getElementById('theme-icon-sun');
  const themeIconMoonEl = document.getElementById('theme-icon-moon');

  let activeMode = Redactor.MODES.FULL;
  let activeView = 'highlighted';
  let lastOutput = '';
  let uploadedFilename = null;
  let lastFocusedBeforeModal = null;

  // =========================================================================
  // View & Modal Navigation
  // =========================================================================

  function showLanding() {
    studioViewEl.classList.add('hidden');
    landingViewEl.classList.remove('hidden');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function enterStudio(options) {
    const opts = options || {};
    landingViewEl.classList.add('hidden');
    studioViewEl.classList.remove('hidden');

    if (opts.loadSample) {
      showUploadStatus('');
      setUploadedFilename(null);
      inputEl.value = SAMPLE_TEXT;
      runSanitization();
    } else if (opts.blank) {
      showUploadStatus('');
      setUploadedFilename(null);
      inputEl.value = '';
      runSanitization();
      inputEl.focus();
    } else {
      runSanitization();
    }

    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function openQuickstartModal() {
    lastFocusedBeforeModal = document.activeElement;
    quickstartModalEl.classList.remove('hidden');
    btnModalSample.focus();
  }

  function closeQuickstartModal() {
    quickstartModalEl.classList.add('hidden');
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function') {
      lastFocusedBeforeModal.focus();
    }
  }

  // =========================================================================
  // Sanitization & Rendering
  // =========================================================================

  function getEnabledTypes() {
    const enabled = {};
    filterCheckboxes.forEach((cb) => {
      enabled[cb.value] = cb.checked;
      const chip = cb.closest('.filter-chip');
      if (chip) {
        chip.classList.toggle('inactive', !cb.checked);
      }
    });
    return enabled;
  }

  function setUploadedFilename(filename) {
    uploadedFilename = filename || null;
    if (uploadedFilename) {
      const target = IOHelpers.buildSanitizedFilename(uploadedFilename).filename;
      fileBadgeEl.textContent = uploadedFilename;
      fileBadgeEl.title = `Loaded local file: ${uploadedFilename} (downloads as ${target})`;
      fileBadgeEl.classList.remove('hidden');
    } else {
      fileBadgeEl.textContent = '';
      fileBadgeEl.title = '';
      fileBadgeEl.classList.add('hidden');
    }
  }

  function showUploadStatus(message) {
    if (!message) {
      uploadStatusEl.textContent = '';
      uploadStatusEl.classList.add('hidden');
      return;
    }
    uploadStatusEl.textContent = message;
    uploadStatusEl.classList.remove('hidden');
  }

  /**
   * Render sanitized output with color-coded spans using safe DOM nodes (no innerHTML XSS).
   */
  function renderHighlightedOutput(rawText, matches) {
    outputHighlightedEl.textContent = '';

    if (!rawText) {
      const placeholder = document.createElement('span');
      placeholder.className = 'output-placeholder';
      placeholder.textContent = 'Sanitized output will appear here live as you type...';
      outputHighlightedEl.appendChild(placeholder);
      return;
    }

    const fragment = document.createDocumentFragment();
    let cursor = 0;

    for (let i = 0; i < matches.length; i++) {
      const m = matches[i];
      if (m.start > cursor) {
        fragment.appendChild(document.createTextNode(rawText.slice(cursor, m.start)));
      }
      const span = document.createElement('span');
      span.className = `redacted-token redacted-pill pii-tag token-${m.type}`;
      span.textContent = m.replacement;
      span.title = `${TYPE_LABELS[m.type] || m.type} (${m.subtype}) • Pseudonym: ${m.pseudonym}`;
      fragment.appendChild(span);
      cursor = m.end;
    }

    if (cursor < rawText.length) {
      fragment.appendChild(document.createTextNode(rawText.slice(cursor)));
    }

    outputHighlightedEl.appendChild(fragment);
  }

  /**
   * Render audit table rows safely with DOM APIs.
   */
  function renderAuditTable(matches) {
    auditTbody.textContent = '';

    if (matches.length === 0) {
      const tr = document.createElement('tr');
      tr.className = 'empty-row';
      const td = document.createElement('td');
      td.colSpan = 6;
      td.textContent = inputEl.value
        ? 'No PII entities detected for the currently enabled detectors.'
        : 'Enter text above, upload a .txt/.csv file, or click "Load Sample Data" to test detection and live redaction modes.';
      tr.appendChild(td);
      auditTbody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    matches.forEach((m, idx) => {
      const tr = document.createElement('tr');

      const tdIdx = document.createElement('td');
      tdIdx.className = 'mono-cell';
      tdIdx.textContent = String(idx + 1);

      const tdType = document.createElement('td');
      const badge = document.createElement('span');
      badge.className = `type-badge token-${m.type}`;
      badge.textContent = m.subtype && m.subtype !== TYPE_LABELS[m.type]
        ? `${TYPE_LABELS[m.type]} · ${m.subtype}`
        : TYPE_LABELS[m.type];
      tdType.appendChild(badge);

      const tdOrig = document.createElement('td');
      tdOrig.className = 'mono-cell';
      tdOrig.textContent = m.value;

      const tdRedacted = document.createElement('td');
      tdRedacted.className = 'mono-cell';
      tdRedacted.textContent = m.replacement;

      const tdPseudo = document.createElement('td');
      tdPseudo.className = 'mono-cell';
      tdPseudo.textContent = m.pseudonym;

      const tdSpan = document.createElement('td');
      tdSpan.className = 'mono-cell';
      tdSpan.textContent = `[${m.start}, ${m.end})`;

      tr.append(tdIdx, tdType, tdOrig, tdRedacted, tdPseudo, tdSpan);
      fragment.appendChild(tr);
    });

    auditTbody.appendChild(fragment);
  }

  /**
   * Render notice when 13-19 digit numbers fail Luhn check and are safely ignored.
   */
  function renderLuhnNotice(rejectedCards) {
    if (!rejectedCards || rejectedCards.length === 0) {
      luhnNoticeEl.classList.add('hidden');
      luhnNoticeEl.textContent = '';
      return;
    }

    luhnNoticeEl.classList.remove('hidden');
    luhnNoticeEl.textContent = '';

    const strong = document.createElement('strong');
    strong.textContent = 'Luhn Check Active: ';
    luhnNoticeEl.appendChild(strong);

    const intro = document.createTextNode(
      `Ignored ${rejectedCards.length} non-card 13–19 digit ${rejectedCards.length === 1 ? 'number' : 'numbers'} that failed Luhn validation: `
    );
    luhnNoticeEl.appendChild(intro);

    rejectedCards.forEach((rc, i) => {
      if (i > 0) luhnNoticeEl.appendChild(document.createTextNode(', '));
      const code = document.createElement('code');
      code.textContent = rc.value;
      luhnNoticeEl.appendChild(code);
    });
  }

  /**
   * Re-run detection and redaction live whenever input, mode, or filters change.
   */
  function runSanitization() {
    const rawText = inputEl.value;
    const enabledTypes = getEnabledTypes();

    inputStatsEl.textContent = `${rawText.length.toLocaleString()} chars`;

    const result = Redactor.redact(rawText, {
      mode: activeMode,
      enabledTypes
    });

    lastOutput = result.output;
    outputPlainEl.value = result.output;
    renderHighlightedOutput(rawText, result.matches);
    renderAuditTable(result.matches);
    renderLuhnNotice(result.rejectedCards);

    // Update live counts
    const total = result.counts.TOTAL;
    totalCountPill.textContent = `${total} ${total === 1 ? 'detection' : 'detections'}`;

    const unique = result.pseudonymMap.length;
    uniqueCountEl.textContent = `${unique} unique ${unique === 1 ? 'entity' : 'entities'}`;

    Detector.ALL_TYPES.forEach((type) => {
      const el = document.getElementById(`count-${type}`);
      if (el) el.textContent = String(result.counts[type] || 0);
    });
  }

  function setView(view) {
    activeView = view;
    const isHighlighted = view === 'highlighted';
    tabHighlighted.classList.toggle('active', isHighlighted);
    tabHighlighted.setAttribute('aria-selected', String(isHighlighted));
    tabPlain.classList.toggle('active', !isHighlighted);
    tabPlain.setAttribute('aria-selected', String(!isHighlighted));

    outputHighlightedEl.classList.toggle('hidden', !isHighlighted);
    outputPlainEl.classList.toggle('hidden', isHighlighted);
  }

  /**
   * Read a local .txt or .csv file via FileReader and populate Input Text.
   */
  function handleFileUpload(event) {
    const file = event.target.files && event.target.files[0];
    event.target.value = '';

    if (!file) return;

    if (!IOHelpers.isSupportedUploadFile(file.name)) {
      showUploadStatus(`Unsupported file "${file.name}". Please choose a .txt or .csv file.`);
      return;
    }

    showUploadStatus('');

    const reader = new FileReader();
    reader.onload = () => {
      inputEl.value = typeof reader.result === 'string' ? reader.result : '';
      setUploadedFilename(file.name);
      runSanitization();
    };
    reader.onerror = () => {
      showUploadStatus(`Could not read local file "${file.name}". Please try again.`);
    };
    reader.readAsText(file, 'UTF-8');
  }

  /**
   * Export the current sanitized output text respecting active redaction mode,
   * active view, and uploaded filename.
   */
  function handleDownloadOutput() {
    const currentText = activeView === 'plain' ? outputPlainEl.value : lastOutput;
    if (!currentText) {
      flashButtonLabel(btnDownload, 'Nothing to Export');
      return;
    }

    const { filename, mimeType } = IOHelpers.buildSanitizedFilename(uploadedFilename);
    IOHelpers.triggerBlobDownload(currentText, filename, mimeType);
    flashButtonLabel(btnDownload, 'Downloaded!');
  }

  function handleExportPromptLog() {
    const markdown = IOHelpers.formatPromptLogMarkdown(PROMPT_LOG_ENTRIES, new Date());
    IOHelpers.triggerBlobDownload(markdown, 'prompt-log.md', 'text/markdown;charset=utf-8');
    flashButtonLabel(btnExportPromptLog, 'Exported!');
  }

  function flashButtonLabel(buttonEl, tempLabel) {
    const originalLabel = buttonEl.dataset.originalLabel || buttonEl.textContent;
    buttonEl.dataset.originalLabel = originalLabel;
    buttonEl.textContent = tempLabel;
    clearTimeout(buttonEl._flashTimer);
    buttonEl._flashTimer = setTimeout(() => {
      buttonEl.textContent = originalLabel;
    }, 1500);
  }

  // Theme Toggle (100% local)
  function syncThemeUI(theme) {
    const isDark = theme === ThemeManager.THEMES.DARK;

    btnThemeToggle.setAttribute('aria-pressed', String(!isDark));
    btnThemeToggle.title = isDark
      ? 'Switch to Clean Privacy Light Mode'
      : 'Switch to Security Dark Mode';
    themeToggleLabelEl.textContent = isDark ? 'Light Mode' : 'Dark Mode';
    themeIconSunEl.classList.toggle('hidden', !isDark);
    themeIconMoonEl.classList.toggle('hidden', isDark);
  }

  function handleThemeToggle() {
    const nextTheme = ThemeManager.toggleTheme();
    syncThemeUI(nextTheme);
  }

  // Event wiring — Landing & Modal
  btnBrandHome.addEventListener('click', showLanding);
  btnBackOverview.addEventListener('click', showLanding);
  btnStartStudio.addEventListener('click', openQuickstartModal);
  btnStartSample.addEventListener('click', () => enterStudio({ loadSample: true }));
  btnHowItHelps.addEventListener('click', openQuickstartModal);

  btnModalClose.addEventListener('click', closeQuickstartModal);
  btnModalSample.addEventListener('click', () => {
    closeQuickstartModal();
    enterStudio({ loadSample: true });
  });
  btnModalBlank.addEventListener('click', () => {
    closeQuickstartModal();
    enterStudio({ blank: true });
  });

  quickstartModalEl.addEventListener('click', (event) => {
    if (event.target === quickstartModalEl) {
      closeQuickstartModal();
    }
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !quickstartModalEl.classList.contains('hidden')) {
      closeQuickstartModal();
    }
  });

  // Event wiring — Studio Controls
  btnThemeToggle.addEventListener('click', handleThemeToggle);
  inputEl.addEventListener('input', runSanitization);
  fileUploadEl.addEventListener('change', handleFileUpload);

  modeRadios.forEach((radio) => {
    radio.addEventListener('change', () => {
      if (radio.checked) {
        activeMode = radio.value;
        runSanitization();
      }
    });
  });

  filterCheckboxes.forEach((cb) => {
    cb.addEventListener('change', runSanitization);
  });

  tabHighlighted.addEventListener('click', () => setView('highlighted'));
  tabPlain.addEventListener('click', () => setView('plain'));

  btnSample.addEventListener('click', () => {
    showUploadStatus('');
    setUploadedFilename(null);
    inputEl.value = SAMPLE_TEXT;
    runSanitization();
  });

  btnClear.addEventListener('click', () => {
    showUploadStatus('');
    setUploadedFilename(null);
    inputEl.value = '';
    runSanitization();
    inputEl.focus();
  });

  btnCopy.addEventListener('click', async () => {
    const currentText = activeView === 'plain' ? outputPlainEl.value : lastOutput;
    if (!currentText) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(currentText);
      } else {
        outputPlainEl.classList.remove('hidden');
        outputPlainEl.select();
        document.execCommand('copy');
        if (activeView === 'highlighted') {
          outputPlainEl.classList.add('hidden');
        }
      }
      flashButtonLabel(btnCopy, 'Copied!');
    } catch {
      flashButtonLabel(btnCopy, 'Copy Failed');
    }
  });

  btnDownload.addEventListener('click', handleDownloadOutput);
  btnExportPromptLog.addEventListener('click', handleExportPromptLog);

  // Initial render (opens on Landing Overview)
  syncThemeUI(ThemeManager.getCurrentTheme());
  runSanitization();
})();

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
    '[2026-11-27 11:15:42] TICKET #98412 - Customer Escalation Log',
    'Customer Name: Aarav Kulkarni | Primary Email: aarav.kulkarni@example.com',
    'Backup Contact: aarav.kulkarni@example.com | Phone: +91 98765-43210 (Alt: 9123456789 )',
    'KYC Verification -> PAN: ABCDE1234F | Aadhaar: 4589 2310 7845',
    'Login Trace: Source IPv4 192.168.14.88 , Gateway IPv6 2001:0db8:85a3:0000:0000:8a2e:0370:7334',
    'Billing Card (Valid Luhn): 4532 0151 1283 0366',
    'Second Card (Valid Luhn): 5425-2334-3010-9903',
    'Order Reference ID (16-digit Non-Luhn Decoy - MUST NOT REDACT): 1234 5678 9012 3456',
    'Repeat PAN Check: ABCDE1234F verified again on secondary log.'
  ].join('\n');

  const PROMPT_LOG_STORAGE_KEY = 'clientshield_studio_prompt_log_v1';

  const DEFAULT_PROMPT_LOG_MD = [
    '# PromptWars x NIAT_Pune — Prompt Log',
    '',
    '## Prompt 1 — Core PII Detection, Luhn Validation & Redaction Modes',
    'Build a 100% client-side, browser-based PII Sanitization & Redaction web tool using HTML, CSS, and JavaScript with zero external server requests. Detect emails, phone numbers, IPv4/IPv6 addresses, Indian PAN, Indian Aadhaar, and Luhn-validated credit card numbers (ignoring non-Luhn 16-digit decoys). Support Full Mask, Partial Mask, and Consistent Pseudonymization.',
    '',
    '## Prompt 2 — Side-by-Side Diff View, Audit Table & .txt/.csv I/O',
    'Add local .txt/.csv upload via FileReader remembering the filename (<name>_sanitized.<ext>), Download Output via Blob + URL.createObjectURL, side-by-side Highlighted PII Detections and Sanitized Live Preview, Detection & Redaction Audit Table, and downloadable prompt-log.md deliverable.',
    '',
    '## Prompt 3 — Dual Theme System & Landing Overview',
    'Apply Security Dark Mode (#0B1120 default) and Clean Privacy Light Mode (#F8FAFC) CSS variables with localStorage persistence, Landing Overview with 4 benefit cards, Quick-Start popup modal, and ClientShield Studio branding.',
    '',
    '## Prompt 4 — Digit-Boundary Lookarounds & Diff Pill Spacing',
    'Add digit-boundary lookarounds ((?<![0-9][ -]?) and (?![ -]?[0-9])) to Aadhaar and Phone regexes so 12-digit slices inside 16-digit non-Luhn decoys (e.g., 1234 5678 9012 3456) are never falsely flagged, and increase .diff-box line-height (2.05) with inline-block .pii-tag/.redacted-pill badges.'
  ].join('\n');

  const TYPE_LABELS = {
    EMAIL: 'EMAIL',
    PHONE: 'PHONE',
    IP: 'IP',
    PAN: 'PAN',
    AADHAAR: 'AADHAAR',
    CREDIT_CARD: 'CARD'
  };

  const MODE_DISPLAY = {
    full: 'Mode: Full Mask',
    partial: 'Mode: Partial Mask',
    pseudonym: 'Mode: Pseudonymize'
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
  const originalHighlightedEl = document.getElementById('original-highlighted');
  const outputHighlightedEl = document.getElementById('output-highlighted');
  const outputPlainEl = document.getElementById('output-plain');
  const activeModeBadgeEl = document.getElementById('active-mode-badge');
  const btnSample = document.getElementById('btn-sample');
  const btnClear = document.getElementById('btn-clear');
  const btnCopy = document.getElementById('btn-copy');
  const btnDownload = document.getElementById('btn-download');
  const btnExportPromptLog = document.getElementById('btn-export-prompt-log');
  const promptLogEditorEl = document.getElementById('prompt-log-editor');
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
  // Sanitization & Side-by-Side Diff Rendering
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
   * Render original text with color-coded PII highlight pills (left diff pane).
   */
  function renderOriginalHighlighted(rawText, matches) {
    originalHighlightedEl.textContent = '';

    if (!rawText) {
      const placeholder = document.createElement('span');
      placeholder.className = 'output-placeholder';
      placeholder.textContent = 'Detected PII spans in your original text will be highlighted here...';
      originalHighlightedEl.appendChild(placeholder);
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
      span.className = `pii-tag token-${m.type}`;
      span.textContent = m.value;
      span.title = `${TYPE_LABELS[m.type] || m.type} (${m.subtype}) • Span [${m.start}, ${m.end})`;
      fragment.appendChild(span);
      cursor = m.end;
    }

    if (cursor < rawText.length) {
      fragment.appendChild(document.createTextNode(rawText.slice(cursor)));
    }

    originalHighlightedEl.appendChild(fragment);
  }

  /**
   * Render sanitized output with crisp redacted pill badges (right diff pane).
   */
  function renderSanitizedHighlighted(rawText, matches) {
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
      span.className = 'redacted-token redacted-pill';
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
      badge.textContent = TYPE_LABELS[m.type] || m.type;
      badge.title = m.subtype || m.type;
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
    activeModeBadgeEl.textContent = MODE_DISPLAY[activeMode] || 'Mode: Full Mask';

    const result = Redactor.redact(rawText, {
      mode: activeMode,
      enabledTypes
    });

    lastOutput = result.output;
    outputPlainEl.value = result.output;
    renderOriginalHighlighted(rawText, result.matches);
    renderSanitizedHighlighted(rawText, result.matches);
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

  // =========================================================================
  // File Upload, Download & Editable Prompt Log Deliverable
  // =========================================================================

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

  function loadPromptLogText() {
    try {
      const saved = window.localStorage.getItem(PROMPT_LOG_STORAGE_KEY);
      if (saved && saved.trim().length > 0) return saved;
    } catch {
      // Ignore storage restrictions
    }
    return DEFAULT_PROMPT_LOG_MD;
  }

  function savePromptLogText(value) {
    try {
      window.localStorage.setItem(PROMPT_LOG_STORAGE_KEY, value);
    } catch {
      // Ignore storage restrictions
    }
  }

  function handleExportPromptLog() {
    const markdown = promptLogEditorEl.value.trim() || DEFAULT_PROMPT_LOG_MD;
    IOHelpers.triggerBlobDownload(markdown, 'prompt-log.md', 'text/markdown;charset=utf-8');
    flashButtonLabel(btnExportPromptLog, 'Downloaded!');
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
  promptLogEditorEl.addEventListener('input', () => savePromptLogText(promptLogEditorEl.value));

  // Initial render (opens on Landing Overview)
  promptLogEditorEl.value = loadPromptLogText();
  syncThemeUI(ThemeManager.getCurrentTheme());
  runSanitization();
})();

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

  const FLASH_DURATION_MS = 1500;
  const PROMPT_LOG_STORAGE_KEY = 'clientshield_studio_prompt_log_v1';
  const FOCUSABLE_SELECTOR =
    'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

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
    'Apply Security Dark Mode (#0B1120 default) and Clean Privacy Light Mode (#F8FAFC) CSS variables with localStorage persistence, Split Hero Landing Overview, 4-step workflow bar, 6 feature cards, Quick-Start popup modal, and ClientShield Studio branding.',
    '',
    '## Prompt 4 — Digit-Boundary Lookarounds & Diff Pill Spacing',
    'Add digit-boundary lookarounds ((?<![0-9][ -]?) and (?![ -]?[0-9])) to Aadhaar and Phone regexes so 12-digit slices inside 16-digit non-Luhn decoys (e.g., 1234 5678 9012 3456) are never falsely flagged, and increase .diff-box line-height (2.05) with inline-block .pii-tag/.redacted-pill badges.'
  ].join('\n');

  const TYPE_LABELS = Object.freeze({
    EMAIL: 'EMAIL',
    PHONE: 'PHONE',
    IP: 'IP',
    PAN: 'PAN',
    AADHAAR: 'AADHAAR',
    CREDIT_CARD: 'CARD'
  });

  const MODE_DISPLAY = Object.freeze({
    full: 'Mode: Full Mask',
    partial: 'Mode: Partial Mask',
    pseudonym: 'Mode: Pseudonymize'
  });

  const dom = Object.freeze({
    appShell: document.getElementById('app-shell'),
    landingView: document.getElementById('landing-view'),
    studioView: document.getElementById('studio-view'),
    btnBrandHome: document.getElementById('btn-brand-home'),
    btnBackOverview: document.getElementById('btn-back-overview'),
    btnStartStudio: document.getElementById('btn-start-studio'),
    btnStartSample: document.getElementById('btn-start-sample'),
    btnHowItHelps: document.getElementById('btn-how-it-helps'),
    modal: document.getElementById('quickstart-modal'),
    btnModalClose: document.getElementById('btn-modal-close'),
    btnModalSample: document.getElementById('btn-modal-sample'),
    btnModalBlank: document.getElementById('btn-modal-blank'),
    input: document.getElementById('input-text'),
    inputStats: document.getElementById('input-stats'),
    fileUpload: document.getElementById('file-upload'),
    fileBadge: document.getElementById('file-badge'),
    uploadStatus: document.getElementById('upload-status'),
    originalHighlighted: document.getElementById('original-highlighted'),
    outputHighlighted: document.getElementById('output-highlighted'),
    outputPlain: document.getElementById('output-plain'),
    activeModeBadge: document.getElementById('active-mode-badge'),
    btnSample: document.getElementById('btn-sample'),
    btnClear: document.getElementById('btn-clear'),
    btnCopy: document.getElementById('btn-copy'),
    btnDownload: document.getElementById('btn-download'),
    btnExportPromptLog: document.getElementById('btn-export-prompt-log'),
    promptLogEditor: document.getElementById('prompt-log-editor'),
    tabHighlighted: document.getElementById('tab-highlighted'),
    tabPlain: document.getElementById('tab-plain'),
    totalCountPill: document.getElementById('total-count-pill'),
    uniqueCount: document.getElementById('unique-count'),
    luhnNotice: document.getElementById('luhn-notice'),
    auditTbody: document.getElementById('audit-tbody'),
    modeRadios: document.querySelectorAll('input[name="redaction-mode"]'),
    filterCheckboxes: document.querySelectorAll('#detector-filters input[type="checkbox"]'),
    btnThemeToggle: document.getElementById('btn-theme-toggle'),
    themeToggleLabel: document.getElementById('theme-toggle-label'),
    themeIconSun: document.getElementById('theme-icon-sun'),
    themeIconMoon: document.getElementById('theme-icon-moon')
  });

  const state = {
    activeMode: Redactor.MODES.FULL,
    activeView: 'highlighted',
    lastOutput: '',
    uploadedFilename: null,
    lastFocusedBeforeModal: null
  };

  const flashTimers = new WeakMap();

  /**
   * Scroll to top while respecting prefers-reduced-motion user settings.
   */
  function scrollToTopAccessible() {
    const prefersReduced =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    window.scrollTo({ top: 0, behavior: prefersReduced ? 'auto' : 'smooth' });
  }

  /**
   * Show temporary button confirmation label without mutating DOM expando properties.
   * @param {HTMLButtonElement} buttonEl
   * @param {string} tempLabel
   */
  function flashButtonLabel(buttonEl, tempLabel) {
    const originalLabel = buttonEl.dataset.originalLabel || buttonEl.textContent;
    buttonEl.dataset.originalLabel = originalLabel;
    buttonEl.textContent = tempLabel;

    const existingTimer = flashTimers.get(buttonEl);
    if (existingTimer) clearTimeout(existingTimer);

    const timerId = setTimeout(() => {
      buttonEl.textContent = originalLabel;
      flashTimers.delete(buttonEl);
    }, FLASH_DURATION_MS);
    flashTimers.set(buttonEl, timerId);
  }

  /**
   * Update editor text, reset upload errors/filename state, and re-run sanitization.
   * @param {string} text
   * @param {string|null} filename
   * @param {boolean} [shouldFocus=false]
   */
  function setEditorContent(text, filename, shouldFocus) {
    showUploadStatus('');
    setUploadedFilename(filename);
    dom.input.value = text;
    runSanitization();
    if (shouldFocus) dom.input.focus();
  }

  // =========================================================================
  // View & Accessible Modal Navigation
  // =========================================================================

  function showLanding() {
    dom.studioView.classList.add('hidden');
    dom.landingView.classList.remove('hidden');
    scrollToTopAccessible();
  }

  function enterStudio(options) {
    const opts = options || {};
    dom.landingView.classList.add('hidden');
    dom.studioView.classList.remove('hidden');

    if (opts.loadSample) {
      setEditorContent(SAMPLE_TEXT, null, false);
    } else if (opts.blank) {
      setEditorContent('', null, true);
    } else {
      runSanitization();
    }

    scrollToTopAccessible();
  }

  function openQuickstartModal() {
    state.lastFocusedBeforeModal = document.activeElement;
    dom.modal.classList.remove('hidden');
    if (dom.appShell) dom.appShell.setAttribute('aria-hidden', 'true');
    dom.btnModalSample.focus();
  }

  function closeQuickstartModal() {
    dom.modal.classList.add('hidden');
    if (dom.appShell) dom.appShell.removeAttribute('aria-hidden');
    if (state.lastFocusedBeforeModal && typeof state.lastFocusedBeforeModal.focus === 'function') {
      state.lastFocusedBeforeModal.focus();
    }
  }

  /**
   * Trap keyboard focus inside the Quick-Start dialog while open (WCAG 2.1).
   * @param {KeyboardEvent} event
   */
  function handleModalKeydown(event) {
    if (dom.modal.classList.contains('hidden')) return;

    if (event.key === 'Escape') {
      event.preventDefault();
      closeQuickstartModal();
      return;
    }

    if (event.key !== 'Tab') return;

    const focusables = dom.modal.querySelectorAll(FOCUSABLE_SELECTOR);
    if (focusables.length === 0) return;

    const first = focusables[0];
    const last = focusables[focusables.length - 1];

    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  // =========================================================================
  // Sanitization & Side-by-Side Diff Rendering
  // =========================================================================

  function getEnabledTypes() {
    const enabled = {};
    dom.filterCheckboxes.forEach((cb) => {
      enabled[cb.value] = cb.checked;
      const chip = cb.closest('.filter-chip');
      if (chip) chip.classList.toggle('inactive', !cb.checked);
    });
    return enabled;
  }

  function setUploadedFilename(filename) {
    state.uploadedFilename = filename || null;
    if (state.uploadedFilename) {
      const target = IOHelpers.buildSanitizedFilename(state.uploadedFilename).filename;
      dom.fileBadge.textContent = state.uploadedFilename;
      dom.fileBadge.title = `Loaded local file: ${state.uploadedFilename} (downloads as ${target})`;
      dom.fileBadge.classList.remove('hidden');
    } else {
      dom.fileBadge.textContent = '';
      dom.fileBadge.title = '';
      dom.fileBadge.classList.add('hidden');
    }
  }

  function showUploadStatus(message) {
    dom.uploadStatus.textContent = message || '';
    dom.uploadStatus.classList.toggle('hidden', !message);
  }

  /**
   * Shared safe DOM renderer for both Original Highlighted and Sanitized Preview panes.
   * Uses createTextNode exclusively (zero innerHTML).
   * @param {HTMLElement} container
   * @param {string} rawText
   * @param {Array<Object>} matches
   * @param {{ placeholder: string, getClass: Function, getText: Function, getTitle: Function }} config
   */
  function renderAnnotatedDiff(container, rawText, matches, config) {
    container.textContent = '';

    if (!rawText) {
      const placeholder = document.createElement('span');
      placeholder.className = 'output-placeholder';
      placeholder.textContent = config.placeholder;
      container.appendChild(placeholder);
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
      span.className = config.getClass(m);
      span.textContent = config.getText(m);
      span.title = config.getTitle(m);
      fragment.appendChild(span);
      cursor = m.end;
    }

    if (cursor < rawText.length) {
      fragment.appendChild(document.createTextNode(rawText.slice(cursor)));
    }

    container.appendChild(fragment);
  }

  function createMonoCell(text) {
    const td = document.createElement('td');
    td.className = 'mono-cell';
    td.textContent = text;
    return td;
  }

  /**
   * Render audit table rows safely with DOM APIs.
   * @param {Array<Object>} matches
   */
  function renderAuditTable(matches) {
    dom.auditTbody.textContent = '';

    if (matches.length === 0) {
      const tr = document.createElement('tr');
      tr.className = 'empty-row';
      const td = document.createElement('td');
      td.colSpan = 6;
      td.textContent = dom.input.value
        ? 'No PII entities detected for the currently enabled detectors.'
        : 'Enter text above, upload a .txt/.csv file, or click "Load Sample Data" to test detection and live redaction modes.';
      tr.appendChild(td);
      dom.auditTbody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    matches.forEach((m, idx) => {
      const tr = document.createElement('tr');

      const tdType = document.createElement('td');
      const badge = document.createElement('span');
      badge.className = `type-badge token-${m.type}`;
      badge.textContent = TYPE_LABELS[m.type] || m.type;
      badge.title = m.subtype || m.type;
      tdType.appendChild(badge);

      tr.append(
        createMonoCell(String(idx + 1)),
        tdType,
        createMonoCell(m.value),
        createMonoCell(m.replacement),
        createMonoCell(m.pseudonym),
        createMonoCell(`[${m.start}, ${m.end})`)
      );
      fragment.appendChild(tr);
    });

    dom.auditTbody.appendChild(fragment);
  }

  /**
   * Render notice when 13-19 digit numbers fail Luhn validation and are safely ignored.
   * @param {Array<Object>} rejectedCards
   */
  function renderLuhnNotice(rejectedCards) {
    if (!rejectedCards || rejectedCards.length === 0) {
      dom.luhnNotice.classList.add('hidden');
      dom.luhnNotice.textContent = '';
      return;
    }

    dom.luhnNotice.classList.remove('hidden');
    dom.luhnNotice.textContent = '';

    const strong = document.createElement('strong');
    strong.textContent = 'Luhn Check Active: ';
    dom.luhnNotice.appendChild(strong);

    const noun = rejectedCards.length === 1 ? 'number' : 'numbers';
    dom.luhnNotice.appendChild(
      document.createTextNode(
        `Ignored ${rejectedCards.length} non-card 13–19 digit ${noun} that failed Luhn validation: `
      )
    );

    rejectedCards.forEach((rc, i) => {
      if (i > 0) dom.luhnNotice.appendChild(document.createTextNode(', '));
      const code = document.createElement('code');
      code.textContent = rc.value;
      dom.luhnNotice.appendChild(code);
    });
  }

  /**
   * Re-run detection and redaction live whenever input, mode, or filters change.
   */
  function runSanitization() {
    const rawText = dom.input.value;
    const enabledTypes = getEnabledTypes();

    dom.inputStats.textContent = `${rawText.length.toLocaleString()} chars`;
    dom.activeModeBadge.textContent = MODE_DISPLAY[state.activeMode] || MODE_DISPLAY.full;

    const result = Redactor.redact(rawText, {
      mode: state.activeMode,
      enabledTypes
    });

    state.lastOutput = result.output;
    dom.outputPlain.value = result.output;

    renderAnnotatedDiff(dom.originalHighlighted, rawText, result.matches, {
      placeholder: 'Detected PII spans in your original text will be highlighted here...',
      getClass: (m) => `pii-tag token-${m.type}`,
      getText: (m) => m.value,
      getTitle: (m) => `${TYPE_LABELS[m.type] || m.type} (${m.subtype}) • Span [${m.start}, ${m.end})`
    });

    renderAnnotatedDiff(dom.outputHighlighted, rawText, result.matches, {
      placeholder: 'Sanitized output will appear here live as you type...',
      getClass: () => 'redacted-token redacted-pill',
      getText: (m) => m.replacement,
      getTitle: (m) => `${TYPE_LABELS[m.type] || m.type} (${m.subtype}) • Pseudonym: ${m.pseudonym}`
    });

    renderAuditTable(result.matches);
    renderLuhnNotice(result.rejectedCards);

    const total = result.counts.TOTAL;
    dom.totalCountPill.textContent = `${total} ${total === 1 ? 'detection' : 'detections'}`;

    const unique = result.pseudonymMap.length;
    dom.uniqueCount.textContent = `${unique} unique ${unique === 1 ? 'entity' : 'entities'}`;

    Detector.ALL_TYPES.forEach((type) => {
      const el = document.getElementById(`count-${type}`);
      if (el) el.textContent = String(result.counts[type] || 0);
    });
  }

  function setView(view) {
    state.activeView = view;
    const isHighlighted = view === 'highlighted';
    dom.tabHighlighted.classList.toggle('active', isHighlighted);
    dom.tabHighlighted.setAttribute('aria-selected', String(isHighlighted));
    dom.tabHighlighted.tabIndex = isHighlighted ? 0 : -1;

    dom.tabPlain.classList.toggle('active', !isHighlighted);
    dom.tabPlain.setAttribute('aria-selected', String(!isHighlighted));
    dom.tabPlain.tabIndex = isHighlighted ? -1 : 0;

    dom.outputHighlighted.classList.toggle('hidden', !isHighlighted);
    dom.outputPlain.classList.toggle('hidden', isHighlighted);
  }

  function handleTabKeydown(event) {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const nextView = state.activeView === 'highlighted' ? 'plain' : 'highlighted';
    setView(nextView);
    (nextView === 'highlighted' ? dom.tabHighlighted : dom.tabPlain).focus();
  }

  // =========================================================================
  // File Upload, Download, Clipboard & Prompt Log
  // =========================================================================

  function handleFileUpload(event) {
    const file = event.target.files && event.target.files[0];
    event.target.value = '';
    if (!file) return;

    if (!IOHelpers.isSupportedUploadFile(file.name)) {
      showUploadStatus(`Unsupported file "${file.name}". Please choose a .txt or .csv file.`);
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      setEditorContent(content, file.name, false);
    };
    reader.onerror = () => {
      showUploadStatus(`Could not read local file "${file.name}". Please try again.`);
    };
    reader.readAsText(file, 'UTF-8');
  }

  function getActiveSanitizedText() {
    return state.activeView === 'plain' ? dom.outputPlain.value : state.lastOutput;
  }

  async function copyTextToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const wasHidden = dom.outputPlain.classList.contains('hidden');
    if (wasHidden) dom.outputPlain.classList.remove('hidden');
    dom.outputPlain.select();
    document.execCommand('copy');
    if (wasHidden) dom.outputPlain.classList.add('hidden');
  }

  async function handleCopyOutput() {
    const currentText = getActiveSanitizedText();
    if (!currentText) return;
    try {
      await copyTextToClipboard(currentText);
      flashButtonLabel(dom.btnCopy, 'Copied!');
    } catch {
      flashButtonLabel(dom.btnCopy, 'Copy Failed');
    }
  }

  function handleDownloadOutput() {
    const currentText = getActiveSanitizedText();
    if (!currentText) {
      flashButtonLabel(dom.btnDownload, 'Nothing to Export');
      return;
    }
    const { filename, mimeType } = IOHelpers.buildSanitizedFilename(state.uploadedFilename);
    IOHelpers.triggerBlobDownload(currentText, filename, mimeType);
    flashButtonLabel(dom.btnDownload, 'Downloaded!');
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
    const markdown = dom.promptLogEditor.value.trim() || DEFAULT_PROMPT_LOG_MD;
    IOHelpers.triggerBlobDownload(markdown, 'prompt-log.md', 'text/markdown;charset=utf-8');
    flashButtonLabel(dom.btnExportPromptLog, 'Downloaded!');
  }

  // =========================================================================
  // Theme Sync
  // =========================================================================

  function syncThemeUI(theme) {
    const isDark = theme === ThemeManager.THEMES.DARK;
    dom.btnThemeToggle.setAttribute('aria-pressed', String(!isDark));
    dom.btnThemeToggle.title = isDark
      ? 'Switch to Clean Privacy Light Mode'
      : 'Switch to Security Dark Mode';
    dom.themeToggleLabel.textContent = isDark ? 'Light Mode' : 'Dark Mode';
    dom.themeIconSun.classList.toggle('hidden', !isDark);
    dom.themeIconMoon.classList.toggle('hidden', isDark);
  }

  function handleThemeToggle() {
    syncThemeUI(ThemeManager.toggleTheme());
  }

  // =========================================================================
  // Event Binding & Initialization
  // =========================================================================

  function bindEvents() {
    dom.btnBrandHome.addEventListener('click', showLanding);
    dom.btnBackOverview.addEventListener('click', showLanding);
    dom.btnStartStudio.addEventListener('click', openQuickstartModal);
    dom.btnStartSample.addEventListener('click', () => enterStudio({ loadSample: true }));
    dom.btnHowItHelps.addEventListener('click', openQuickstartModal);

    dom.btnModalClose.addEventListener('click', closeQuickstartModal);
    dom.btnModalSample.addEventListener('click', () => {
      closeQuickstartModal();
      enterStudio({ loadSample: true });
    });
    dom.btnModalBlank.addEventListener('click', () => {
      closeQuickstartModal();
      enterStudio({ blank: true });
    });
    dom.modal.addEventListener('click', (event) => {
      if (event.target === dom.modal) closeQuickstartModal();
    });
    document.addEventListener('keydown', handleModalKeydown);

    dom.btnThemeToggle.addEventListener('click', handleThemeToggle);
    dom.input.addEventListener('input', runSanitization);
    dom.fileUpload.addEventListener('change', handleFileUpload);

    dom.modeRadios.forEach((radio) => {
      radio.addEventListener('change', () => {
        if (radio.checked) {
          state.activeMode = radio.value;
          runSanitization();
        }
      });
    });

    dom.filterCheckboxes.forEach((cb) => cb.addEventListener('change', runSanitization));

    dom.tabHighlighted.addEventListener('click', () => setView('highlighted'));
    dom.tabPlain.addEventListener('click', () => setView('plain'));
    dom.tabHighlighted.addEventListener('keydown', handleTabKeydown);
    dom.tabPlain.addEventListener('keydown', handleTabKeydown);

    dom.btnSample.addEventListener('click', () => setEditorContent(SAMPLE_TEXT, null, false));
    dom.btnClear.addEventListener('click', () => setEditorContent('', null, true));
    dom.btnCopy.addEventListener('click', handleCopyOutput);
    dom.btnDownload.addEventListener('click', handleDownloadOutput);
    dom.btnExportPromptLog.addEventListener('click', handleExportPromptLog);
    dom.promptLogEditor.addEventListener('input', () => savePromptLogText(dom.promptLogEditor.value));
  }

  function init() {
    dom.promptLogEditor.value = loadPromptLogText();
    syncThemeUI(ThemeManager.getCurrentTheme());
    setView('highlighted');
    bindEvents();
    runSanitization();
  }

  init();
})();

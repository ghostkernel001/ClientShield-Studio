/**
 * io-helpers.js
 * Pure 100% client-side helpers for .txt/.csv file validation, sanitized filename
 * generation, Blob downloads, and Prompt Log Markdown export.
 */
(function (root) {
  'use strict';

  const ALLOWED_EXTENSIONS = Object.freeze(['.txt', '.csv']);
  const REVOKE_URL_DELAY_MS = 1000;

  /**
   * Parse filename into base name and lowercase extension.
   * @param {string} filename
   * @returns {{ baseName: string, ext: string, originalName: string }}
   */
  function parseFilename(filename) {
    const clean = String(filename || '').trim().replace(/^.*[\\/]/, '');
    const lastDot = clean.lastIndexOf('.');
    if (lastDot <= 0) {
      return { baseName: clean || 'sanitized_output', ext: '.txt', originalName: clean };
    }
    return {
      baseName: clean.slice(0, lastDot),
      ext: clean.slice(lastDot).toLowerCase(),
      originalName: clean
    };
  }

  /**
   * Check whether a filename has a supported .txt or .csv extension.
   * @param {string} filename
   * @returns {boolean}
   */
  function isSupportedUploadFile(filename) {
    if (!filename || typeof filename !== 'string') return false;
    const lower = filename.trim().toLowerCase();
    return ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext));
  }

  /**
   * Build a clear sanitized download filename based on the uploaded file (if any).
   * Example: "customers.csv" -> "customers_sanitized.csv"
   *          "notes.txt"     -> "notes_sanitized.txt"
   *          null            -> "sanitized_output.txt"
   * @param {string|null|undefined} uploadedFilename
   * @returns {{ filename: string, mimeType: string }}
   */
  function buildSanitizedFilename(uploadedFilename) {
    if (!uploadedFilename || !isSupportedUploadFile(uploadedFilename)) {
      return {
        filename: 'sanitized_output.txt',
        mimeType: 'text/plain;charset=utf-8'
      };
    }

    const { baseName, ext } = parseFilename(uploadedFilename);
    const safeBase = baseName.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'output';
    const sanitizedBase = safeBase.endsWith('_sanitized') ? safeBase : `${safeBase}_sanitized`;
    const mimeType = ext === '.csv' ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8';

    return {
      filename: `${sanitizedBase}${ext}`,
      mimeType
    };
  }

  /**
   * Format an array of prompt log entries into a clean Markdown document for submission.
   * @param {Array<{ id?: string, title: string, timestamp?: string, prompt: string, notes?: string }>} entries
   * @param {Date} [exportedAt]
   * @returns {string}
   */
  function formatPromptLogMarkdown(entries, exportedAt) {
    const list = Array.isArray(entries) ? entries : [];
    const dateStr = (exportedAt instanceof Date ? exportedAt : new Date()).toISOString();

    const lines = [
      '# Prompt Log — ClientShield Studio',
      '',
      '- **Tagline:** Client-Side PII Sanitization & Redaction • PromptWars x NIAT_Pune',
      `- **Exported:** ${dateStr}`,
      `- **Total Prompts:** ${list.length}`,
      '- **Architecture:** 100% Client-Side (HTML, CSS, JavaScript — Zero Server / API Calls)',
      '',
      '---',
      ''
    ];

    if (list.length === 0) {
      lines.push('_No prompts recorded yet._', '');
      return lines.join('\n');
    }

    list.forEach((entry, index) => {
      const title = (entry.title || `Prompt ${index + 1}`).trim();
      const timestamp = (entry.timestamp || '').trim();
      const promptBody = (entry.prompt || '').trim();
      const notes = (entry.notes || '').trim();

      lines.push(`## Prompt ${index + 1}: ${title}`);
      if (timestamp) {
        lines.push(`_Logged: ${timestamp}_`);
      }
      lines.push('');

      if (promptBody) {
        const quoted = promptBody
          .split(/\r?\n/)
          .map((line) => (line.length > 0 ? `> ${line}` : '>'))
          .join('\n');
        lines.push(quoted);
      } else {
        lines.push('> _(Empty prompt)_');
      }

      if (notes) {
        lines.push('', `**Notes:** ${notes}`);
      }

      lines.push('', '---', '');
    });

    return lines.join('\n');
  }

  /**
   * Trigger a 100% local browser file download using Blob + URL.createObjectURL.
   * @param {string} content
   * @param {string} filename
   * @param {string} [mimeType='text/plain;charset=utf-8']
   */
  function triggerBlobDownload(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => {
      URL.revokeObjectURL(url);
    }, REVOKE_URL_DELAY_MS);
  }

  const IOHelpers = Object.freeze({
    ALLOWED_EXTENSIONS,
    parseFilename,
    isSupportedUploadFile,
    buildSanitizedFilename,
    formatPromptLogMarkdown,
    triggerBlobDownload
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = IOHelpers;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.IOHelpers = IOHelpers;
  }
})(typeof window !== 'undefined' ? window : globalThis);

/**
 * redactor.js
 * Implements three live-switchable PII redaction modes:
 *   1. full       - Full Mask: [REDACTED]
 *   2. partial    - Partial Mask: retains minimal non-identifying context
 *   3. pseudonym  - Consistent Pseudonymization: identical canonical values map
 *                   to the exact same placeholder throughout the text (e.g. EMAIL_01, CARD_01).
 */
(function (root) {
  'use strict';

  const Detector =
    typeof module !== 'undefined' && module.exports
      ? require('./detector')
      : root.PIISanitizer.Detector;

  const MODES = {
    FULL: 'full',
    PARTIAL: 'partial',
    PSEUDONYM: 'pseudonym'
  };

  const FULL_MASK_LABEL = {
    EMAIL: '[REDACTED_EMAIL]',
    PHONE: '[REDACTED_PHONE]',
    IP: '[REDACTED_IP]',
    PAN: '[REDACTED_PAN]',
    AADHAAR: '[REDACTED_AADHAAR]',
    CREDIT_CARD: '[REDACTED_CARD]'
  };

  const PSEUDONYM_PREFIX = {
    EMAIL: 'EMAIL',
    PHONE: 'PHONE',
    IP: 'IP',
    PAN: 'PAN',
    AADHAAR: 'AADHAAR',
    CREDIT_CARD: 'CARD'
  };

  /**
   * Mask all digits in `str` with 'X' except the last `keepLast` digits,
   * while preserving separators (spaces, hyphens, parentheses, dots).
   * @param {string} str
   * @param {number} keepLast
   * @returns {string}
   */
  function maskDigitsKeepLast(str, keepLast) {
    const totalDigits = (str.match(/\d/g) || []).length;
    const maskCount = Math.max(0, totalDigits - keepLast);
    let seen = 0;
    return str.replace(/\d/g, (ch) => {
      seen += 1;
      return seen <= maskCount ? 'X' : ch;
    });
  }

  /**
   * Format a partial mask for a single detected entity.
   * @param {Object} match
   * @returns {string}
   */
  function partialMaskEntity(match) {
    const { type, subtype, value } = match;

    switch (type) {
      case 'EMAIL': {
        const atIdx = value.indexOf('@');
        if (atIdx <= 0) return '[REDACTED]';
        const local = value.slice(0, atIdx);
        const domain = value.slice(atIdx + 1);
        const firstChar = local[0];
        return `${firstChar}***@${domain}`;
      }

      case 'CREDIT_CARD': {
        // Preserve existing separators if present; otherwise group as XXXX-XXXX-XXXX-1234
        if (/[ -]/.test(value)) {
          return maskDigitsKeepLast(value, 4);
        }
        const last4 = value.slice(-4);
        const maskedLen = Math.max(0, value.length - 4);
        const groups = [];
        let remaining = maskedLen;
        while (remaining > 0) {
          const take = Math.min(4, remaining);
          groups.push('X'.repeat(take));
          remaining -= take;
        }
        groups.push(last4);
        return groups.join('-');
      }

      case 'PAN': {
        // 10 chars (e.g. ABCDE1234F -> XXXXXX234F)
        return 'X'.repeat(Math.max(0, value.length - 4)) + value.slice(-4);
      }

      case 'AADHAAR': {
        // 12 digits: retain last 4 digits, preserve separator format if present
        return maskDigitsKeepLast(value, 4);
      }

      case 'PHONE': {
        // Preserve leading international country code (e.g. +91, +1, +44) and last 4 digits
        const ccMatch = value.match(/^(\+\d{1,3}|00\d{1,3})([-.\s]+)(.+)$/);
        if (ccMatch) {
          const prefix = ccMatch[1];
          const sep = ccMatch[2];
          const rest = ccMatch[3];
          return prefix + sep + maskDigitsKeepLast(rest, 4);
        }
        // Compact +CC without separators (e.g. +919876543210)
        const compactIntl = value.match(/^(\+91|\+1|\+\d{2})(\d{6,})$/);
        if (compactIntl) {
          return compactIntl[1] + 'X'.repeat(Math.max(0, compactIntl[2].length - 4)) + compactIntl[2].slice(-4);
        }
        return maskDigitsKeepLast(value, 4);
      }

      case 'IP': {
        if (subtype === 'IPv4') {
          const octets = value.split('.');
          return `${octets[0]}.${octets[1]}.XXX.XXX`;
        }
        // IPv6
        if (value.startsWith('::')) {
          return '::XXXX';
        }
        const firstGroup = value.split(':')[0];
        return `${firstGroup}:XXXX:XXXX:XXXX`;
      }

      default:
        return '[REDACTED]';
    }
  }

  /**
   * Sanitize input text using the chosen redaction mode.
   * Reconstructs output in a single O(N) slice pass over non-overlapping matches.
   *
   * @param {string} text
   * @param {Object} [options]
   * @param {'full'|'partial'|'pseudonym'} [options.mode='full']
   * @param {Object<string, boolean>} [options.enabledTypes]
   * @returns {{
   *   output: string,
   *   matches: Array<Object>,
   *   rejectedCards: Array<Object>,
   *   counts: Object<string, number>,
   *   pseudonymMap: Array<{ type: string, canonical: string, token: string, originalSamples: string[], count: number }>
   * }}
   */
  function redact(text, options) {
    const mode = (options && options.mode) || MODES.FULL;
    const { matches, rejectedCards } = Detector.detect(text, options);

    const counts = {
      TOTAL: matches.length,
      EMAIL: 0,
      PHONE: 0,
      IP: 0,
      PAN: 0,
      AADHAAR: 0,
      CREDIT_CARD: 0
    };

    // State for consistent pseudonymization
    const typeCounters = {};
    const canonicalToEntry = new Map();

    const enrichedMatches = matches.map((match) => {
      counts[match.type] = (counts[match.type] || 0) + 1;

      const mapKey = `${match.type}::${match.canonical}`;
      let entry = canonicalToEntry.get(mapKey);
      if (!entry) {
        typeCounters[match.type] = (typeCounters[match.type] || 0) + 1;
        const prefix = PSEUDONYM_PREFIX[match.type] || match.type;
        const indexStr = String(typeCounters[match.type]).padStart(2, '0');
        entry = {
          type: match.type,
          subtype: match.subtype,
          canonical: match.canonical,
          token: `${prefix}_${indexStr}`,
          originalSamples: [match.value],
          count: 1
        };
        canonicalToEntry.set(mapKey, entry);
      } else {
        entry.count += 1;
        if (!entry.originalSamples.includes(match.value)) {
          entry.originalSamples.push(match.value);
        }
      }

      let replacement;
      if (mode === MODES.FULL) {
        replacement = FULL_MASK_LABEL[match.type] || '[REDACTED]';
      } else if (mode === MODES.PARTIAL) {
        replacement = partialMaskEntity(match);
      } else if (mode === MODES.PSEUDONYM) {
        replacement = entry.token;
      } else {
        replacement = '[REDACTED]';
      }

      return Object.assign({}, match, {
        replacement,
        pseudonym: entry.token
      });
    });

    // Single-pass slice reconstruction (safe against overlapping/substring collisions)
    let output = '';
    let cursor = 0;
    for (let i = 0; i < enrichedMatches.length; i++) {
      const m = enrichedMatches[i];
      output += text.slice(cursor, m.start);
      output += m.replacement;
      cursor = m.end;
    }
    output += text.slice(cursor);

    return {
      output,
      matches: enrichedMatches,
      rejectedCards,
      counts,
      pseudonymMap: Array.from(canonicalToEntry.values())
    };
  }

  const Redactor = {
    MODES,
    PSEUDONYM_PREFIX,
    partialMaskEntity,
    redact
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = Redactor;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.Redactor = Redactor;
  }
})(typeof window !== 'undefined' ? window : globalThis);

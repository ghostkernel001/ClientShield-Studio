/**
 * redactor.js
 * Implements three live-switchable PII redaction modes via single-pass O(N) reconstruction:
 *   1. full       - Full Mask: typed tags (e.g., [REDACTED_EMAIL], [REDACTED_CARD])
 *   2. partial    - Partial Mask: retains minimal non-identifying context
 *   3. pseudonym  - Consistent Pseudonymization: identical canonical values map
 *                   to the exact same placeholder throughout the text (e.g., EMAIL_01, CARD_01).
 */
(function (root) {
  'use strict';

  const Detector =
    typeof module !== 'undefined' && module.exports
      ? require('./detector')
      : root.PIISanitizer.Detector;

  const MODES = Object.freeze({
    FULL: 'full',
    PARTIAL: 'partial',
    PSEUDONYM: 'pseudonym'
  });

  const FULL_MASK_LABEL = Object.freeze({
    EMAIL: '[REDACTED_EMAIL]',
    PHONE: '[REDACTED_PHONE]',
    IP: '[REDACTED_IP]',
    PAN: '[REDACTED_PAN]',
    AADHAAR: '[REDACTED_AADHAAR]',
    CREDIT_CARD: '[REDACTED_CARD]'
  });

  const PSEUDONYM_PREFIX = Object.freeze({
    EMAIL: 'EMAIL',
    PHONE: 'PHONE',
    IP: 'IP',
    PAN: 'PAN',
    AADHAAR: 'AADHAAR',
    CREDIT_CARD: 'CARD'
  });

  /**
   * Mask all digits in `str` with 'X' except the last `keepLast` digits,
   * preserving separators (spaces, hyphens, parentheses, dots).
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
   * Partially mask a credit card number while retaining only the last 4 digits.
   * @param {string} value
   * @returns {string}
   */
  function partialMaskCard(value) {
    if (/[ -]/.test(value)) {
      return maskDigitsKeepLast(value, 4);
    }
    const last4 = value.slice(-4);
    const groups = [];
    let remaining = Math.max(0, value.length - 4);
    while (remaining > 0) {
      const take = Math.min(4, remaining);
      groups.push('X'.repeat(take));
      remaining -= take;
    }
    groups.push(last4);
    return groups.join('-');
  }

  /**
   * Partially mask a phone number while keeping optional country code and last 4 digits.
   * @param {string} value
   * @returns {string}
   */
  function partialMaskPhone(value) {
    const ccMatch = value.match(/^(\+\d{1,3}|00\d{1,3})([-.\s]+)(.+)$/);
    if (ccMatch) {
      return ccMatch[1] + ccMatch[2] + maskDigitsKeepLast(ccMatch[3], 4);
    }
    const compactIntl = value.match(/^(\+91|\+1|\+\d{2})(\d{6,})$/);
    if (compactIntl) {
      const maskedMiddle = 'X'.repeat(Math.max(0, compactIntl[2].length - 4));
      return compactIntl[1] + maskedMiddle + compactIntl[2].slice(-4);
    }
    return maskDigitsKeepLast(value, 4);
  }

  /**
   * Format a partial mask for a single detected entity.
   * @param {{ type: string, subtype: string, value: string }} match
   * @returns {string}
   */
  function partialMaskEntity(match) {
    const { type, subtype, value } = match;

    switch (type) {
      case 'EMAIL': {
        const atIdx = value.indexOf('@');
        if (atIdx <= 0) return FULL_MASK_LABEL.EMAIL;
        return `${value[0]}***@${value.slice(atIdx + 1)}`;
      }
      case 'CREDIT_CARD':
        return partialMaskCard(value);
      case 'PAN':
        return 'X'.repeat(Math.max(0, value.length - 4)) + value.slice(-4);
      case 'AADHAAR':
        return maskDigitsKeepLast(value, 4);
      case 'PHONE':
        return partialMaskPhone(value);
      case 'IP': {
        if (subtype === 'IPv4') {
          const octets = value.split('.');
          return `${octets[0]}.${octets[1]}.XXX.XXX`;
        }
        return value.startsWith('::') ? '::XXXX' : `${value.split(':')[0]}:XXXX:XXXX:XXXX`;
      }
      default:
        return '[REDACTED]';
    }
  }

  /**
   * Resolve the replacement string for a match given the active mode and pseudonym token.
   * @param {Object} match
   * @param {string} mode
   * @param {string} pseudonymToken
   * @returns {string}
   */
  function resolveReplacement(match, mode, pseudonymToken) {
    if (mode === MODES.FULL) return FULL_MASK_LABEL[match.type] || '[REDACTED]';
    if (mode === MODES.PARTIAL) return partialMaskEntity(match);
    if (mode === MODES.PSEUDONYM) return pseudonymToken;
    return '[REDACTED]';
  }

  /**
   * Sanitize input text using the chosen redaction mode.
   * @param {string} text
   * @param {{ mode?: 'full'|'partial'|'pseudonym', enabledTypes?: Object<string, boolean> }} [options]
   * @returns {{ output: string, matches: Array<Object>, rejectedCards: Array<Object>, counts: Object<string, number>, pseudonymMap: Array<Object> }}
   */
  function redact(text, options) {
    const safeText = typeof text === 'string' ? text : '';
    const mode = (options && options.mode) || MODES.FULL;
    const { matches, rejectedCards } = Detector.detect(safeText, options);

    const counts = {
      TOTAL: matches.length,
      EMAIL: 0,
      PHONE: 0,
      IP: 0,
      PAN: 0,
      AADHAAR: 0,
      CREDIT_CARD: 0
    };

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

      return Object.assign({}, match, {
        replacement: resolveReplacement(match, mode, entry.token),
        pseudonym: entry.token
      });
    });

    const segments = [];
    let cursor = 0;
    for (let i = 0; i < enrichedMatches.length; i++) {
      const m = enrichedMatches[i];
      segments.push(safeText.slice(cursor, m.start), m.replacement);
      cursor = m.end;
    }
    segments.push(safeText.slice(cursor));

    return {
      output: segments.join(''),
      matches: enrichedMatches,
      rejectedCards,
      counts,
      pseudonymMap: Array.from(canonicalToEntry.values())
    };
  }

  const Redactor = Object.freeze({
    MODES,
    FULL_MASK_LABEL,
    PSEUDONYM_PREFIX,
    partialMaskEntity,
    redact
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = Redactor;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.Redactor = Redactor;
  }
})(typeof window !== 'undefined' ? window : globalThis);

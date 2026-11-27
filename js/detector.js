/**
 * detector.js
 * Multi-pattern PII detection engine with strict validation, digit-boundary
 * lookarounds, and deterministic overlapping-match resolution.
 */
(function (root) {
  'use strict';

  const Validators =
    typeof module !== 'undefined' && module.exports
      ? require('./validators')
      : root.PIISanitizer.Validators;

  /**
   * Tie-breaking priority for equal-length overlaps (longer spans always win containment).
   */
  const TYPE_PRIORITY = Object.freeze({
    EMAIL: 60,
    CREDIT_CARD: 50,
    PAN: 45,
    IP: 40,
    AADHAAR: 35,
    PHONE: 30
  });

  const ALL_TYPES = Object.freeze(['EMAIL', 'PHONE', 'IP', 'PAN', 'AADHAAR', 'CREDIT_CARD']);

  const DEFAULT_ENABLED_TYPES = Object.freeze({
    EMAIL: true,
    PHONE: true,
    IP: true,
    PAN: true,
    AADHAAR: true,
    CREDIT_CARD: true
  });

  /**
   * Pattern specifications for candidate extraction prior to strict validation.
   */
  const PATTERNS = Object.freeze({
    EMAIL: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])/g,
    CREDIT_CARD: /(?<![A-Za-z0-9+])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])/g,
    PAN: /(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/g,
    AADHAAR: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)[2-9]\d{3}(?:([ -])\d{4}\1\d{4}|\d{8})(?![A-Za-z0-9])(?![ -]?[0-9])/g,
    IPV4: /(?<![A-Za-z0-9.])(?<!\d\.)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![A-Za-z0-9])(?!\.\d)/g,
    IPV6: /(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|[0-9A-Fa-f]{0,4})(?![A-Za-z0-9:])(?!\.\d)/g,
    PHONE_INTL: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)(?:\+|00)[1-9]\d{0,2}(?:[-.\s]?(?:\(\d{1,5}\)|\d{1,5})){1,5}(?![A-Za-z0-9])(?![ -]?[0-9])/g,
    PHONE_INDIAN: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)(?:(?:91[-.\s]|0)?[6-9]\d{4}[-.\s]?\d{5}|(?:91[-.\s]|0)?[6-9]\d{2}[-.\s]\d{3}[-.\s]\d{4})(?![A-Za-z0-9])(?![ -]?[0-9])/g,
    PHONE_FORMATTED: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)(?:1[-.\s])?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?![A-Za-z0-9])(?![ -]?[0-9])/g
  });

  /**
   * Execute a global regex against input text and collect match spans.
   * @param {RegExp} regex
   * @param {string} text
   * @returns {Array<{ value: string, start: number, end: number }>}
   */
  function findRegexMatches(regex, text) {
    const results = [];
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(text)) !== null) {
      if (match[0].length === 0) {
        regex.lastIndex++;
        continue;
      }
      results.push({
        value: match[0],
        start: match.index,
        end: match.index + match[0].length
      });
    }
    return results;
  }

  /**
   * Construct a normalized detection candidate object.
   * @param {string} type
   * @param {string} subtype
   * @param {string} value
   * @param {number} start
   * @param {number} end
   * @param {string} canonical
   * @param {number} [priorityOffset=0]
   * @returns {Object}
   */
  function createCandidate(type, subtype, value, start, end, canonical, priorityOffset) {
    return {
      type,
      subtype,
      value,
      start,
      end,
      canonical,
      priority: (TYPE_PRIORITY[type] || 0) + (priorityOffset || 0)
    };
  }

  function extractEmails(text, candidates) {
    for (const hit of findRegexMatches(PATTERNS.EMAIL, text)) {
      if (Validators.isValidEmail(hit.value)) {
        candidates.push(
          createCandidate('EMAIL', 'Email', hit.value, hit.start, hit.end, Validators.canonicalize('EMAIL', hit.value))
        );
      }
    }
  }

  function extractCreditCards(text, candidates, rejectedCards) {
    for (const hit of findRegexMatches(PATTERNS.CREDIT_CARD, text)) {
      if (Validators.isValidLuhn(hit.value)) {
        candidates.push(
          createCandidate(
            'CREDIT_CARD',
            'Luhn-Verified Card',
            hit.value,
            hit.start,
            hit.end,
            Validators.canonicalize('CREDIT_CARD', hit.value)
          )
        );
      } else {
        const digits = Validators.digitsOnly(hit.value);
        if (digits.length >= 13 && digits.length <= 19) {
          rejectedCards.push({
            value: hit.value,
            start: hit.start,
            end: hit.end,
            reason: 'Failed Luhn checksum'
          });
        }
      }
    }
  }

  function extractPANs(text, candidates) {
    for (const hit of findRegexMatches(PATTERNS.PAN, text)) {
      if (Validators.isValidPAN(hit.value)) {
        candidates.push(
          createCandidate('PAN', 'Indian PAN', hit.value, hit.start, hit.end, Validators.canonicalize('PAN', hit.value))
        );
      }
    }
  }

  function extractIPs(text, candidates) {
    for (const hit of findRegexMatches(PATTERNS.IPV6, text)) {
      let val = hit.value;
      let end = hit.end;
      if (val.endsWith(':') && !val.endsWith('::')) {
        val = val.slice(0, -1);
        end -= 1;
      }
      if (Validators.isValidIPv6(val)) {
        candidates.push(
          createCandidate('IP', 'IPv6', val, hit.start, end, Validators.canonicalize('IP', val, 'IPv6'), 1)
        );
      }
    }

    for (const hit of findRegexMatches(PATTERNS.IPV4, text)) {
      if (Validators.isValidIPv4(hit.value)) {
        candidates.push(
          createCandidate('IP', 'IPv4', hit.value, hit.start, hit.end, Validators.canonicalize('IP', hit.value, 'IPv4'))
        );
      }
    }
  }

  function extractAadhaar(text, candidates) {
    for (const hit of findRegexMatches(PATTERNS.AADHAAR, text)) {
      if (Validators.isValidAadhaar(hit.value)) {
        candidates.push(
          createCandidate(
            'AADHAAR',
            'Indian Aadhaar',
            hit.value,
            hit.start,
            hit.end,
            Validators.canonicalize('AADHAAR', hit.value)
          )
        );
      }
    }
  }

  function extractPhones(text, candidates) {
    const phonePatterns = [PATTERNS.PHONE_INTL, PATTERNS.PHONE_INDIAN, PATTERNS.PHONE_FORMATTED];
    for (const regex of phonePatterns) {
      for (const hit of findRegexMatches(regex, text)) {
        const check = Validators.validatePhone(hit.value);
        if (check.valid) {
          candidates.push(createCandidate('PHONE', check.subtype, hit.value, hit.start, hit.end, check.canonical));
        }
      }
    }
  }

  /**
   * Resolve overlapping candidate matches deterministically:
   * 1) Prefer longer spans (containing matches always win).
   * 2) Break equal-length ties by TYPE_PRIORITY.
   * 3) Break remaining ties left-to-right by start offset.
   * @param {Array<Object>} candidates
   * @returns {Array<Object>}
   */
  function resolveOverlaps(candidates) {
    if (candidates.length <= 1) return candidates.slice();

    const sorted = candidates.slice().sort((a, b) => {
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      const prioDiff = (b.priority || 0) - (a.priority || 0);
      if (prioDiff !== 0) return prioDiff;
      return a.start - b.start;
    });

    const accepted = [];
    for (let i = 0; i < sorted.length; i++) {
      const cand = sorted[i];
      const overlaps = accepted.some((kept) => cand.start < kept.end && cand.end > kept.start);
      if (!overlaps) accepted.push(cand);
    }

    accepted.sort((a, b) => a.start - b.start);
    return accepted;
  }

  /**
   * Detect and validate all enabled PII entities in the input text.
   * @param {string} text
   * @param {{ enabledTypes?: Object<string, boolean> }} [options]
   * @returns {{ matches: Array<Object>, rejectedCards: Array<Object> }}
   */
  function detect(text, options) {
    if (!text || typeof text !== 'string') {
      return { matches: [], rejectedCards: [] };
    }

    const enabled = Object.assign({}, DEFAULT_ENABLED_TYPES, options && options.enabledTypes);
    const candidates = [];
    const rejectedCards = [];

    if (enabled.EMAIL) extractEmails(text, candidates);
    if (enabled.CREDIT_CARD) extractCreditCards(text, candidates, rejectedCards);
    if (enabled.PAN) extractPANs(text, candidates);
    if (enabled.IP) extractIPs(text, candidates);
    if (enabled.AADHAAR) extractAadhaar(text, candidates);
    if (enabled.PHONE) extractPhones(text, candidates);

    const matches = resolveOverlaps(candidates);
    const filteredRejectedCards = rejectedCards.filter(
      (rc) => !matches.some((m) => rc.start < m.end && rc.end > m.start)
    );

    return { matches, rejectedCards: filteredRejectedCards };
  }

  const Detector = Object.freeze({
    ALL_TYPES,
    TYPE_PRIORITY,
    detect,
    resolveOverlaps
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = Detector;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.Detector = Detector;
  }
})(typeof window !== 'undefined' ? window : globalThis);

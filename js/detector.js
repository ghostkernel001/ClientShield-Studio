/**
 * detector.js
 * Multi-pattern PII detection engine with strict validation and deterministic
 * overlapping-match resolution.
 */
(function (root) {
  'use strict';

  const Validators =
    typeof module !== 'undefined' && module.exports
      ? require('./validators')
      : root.PIISanitizer.Validators;

  /**
   * Priority used as a deterministic tie-breaker when two matches have equal length
   * (longer spans always win containment conflicts).
   */
  const TYPE_PRIORITY = {
    EMAIL: 60,
    CREDIT_CARD: 50,
    PAN: 45,
    IP: 40,
    AADHAAR: 35,
    PHONE: 30
  };

  const ALL_TYPES = ['EMAIL', 'PHONE', 'IP', 'PAN', 'AADHAAR', 'CREDIT_CARD'];

  /**
   * Pattern specifications for candidate extraction before strict validation.
   */
  const PATTERNS = {
    // Email candidate: boundary-safe around local@domain.tld
    EMAIL: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![A-Za-z0-9._%+-])/g,

    // Credit card candidate: 13-19 digits with optional single space or hyphen separators
    CREDIT_CARD: /(?<![A-Za-z0-9+])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])/g,

    // Indian PAN: 5 uppercase letters + 4 digits + 1 uppercase letter
    PAN: /(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/g,

    // Indian Aadhaar: 12 digits starting with 2-9, either unbroken or 4-4-4 with consistent space/hyphen.
    // Strict digit-boundary lookarounds prevent matching the last 12 digits of a 16-digit non-Luhn ID (e.g. 1234 5678 9012 3456).
    AADHAAR: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)[2-9]\d{3}(?:([ -])\d{4}\1\d{4}|\d{8})(?![A-Za-z0-9])(?![ -]?[0-9])/g,

    // IPv4 candidate: 4 dot-separated octets; avoids version numbers like v1.2.3.4 or 1.2.3.4.5
    IPV4: /(?<![A-Za-z0-9.])(?<!\d\.)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![A-Za-z0-9])(?!\.\d)/g,

    // IPv6 candidate: hex/colon groups (including compressed :: and IPv4-mapped endings)
    IPV6: /(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|[0-9A-Fa-f]{0,4})(?![A-Za-z0-9:])(?!\.\d)/g,

    // Phone candidates (multiple clean formats combined, guarded with digit-boundary lookarounds):
    // 1) International with + or 00 prefix (e.g., +91 98765 43210, +1 (555) 234-5678, +44 20 7946 0958)
    // 2) Indian mobile with optional 91- / 91 / 0 prefix or bare 10-digit [6-9]XXXXXXXXX (with optional grouping)
    // 3) Formatted NANP/local phones like (555) 234-5678, 555-234-5678, 1-800-555-0199
    PHONE_INTL: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)(?:\+|00)[1-9]\d{0,2}(?:[-.\s]?(?:\(\d{1,5}\)|\d{1,5})){1,5}(?![A-Za-z0-9])(?![ -]?[0-9])/g,
    PHONE_INDIAN: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)(?:(?:91[-.\s]|0)?[6-9]\d{4}[-.\s]?\d{5}|(?:91[-.\s]|0)?[6-9]\d{2}[-.\s]\d{3}[-.\s]\d{4})(?![A-Za-z0-9])(?![ -]?[0-9])/g,
    PHONE_FORMATTED: /(?<![A-Za-z0-9+])(?<![0-9][ -]?)(?:1[-.\s])?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?![A-Za-z0-9])(?![ -]?[0-9])/g
  };

  /**
   * Run a global regex and collect all matches.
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
   * Resolve overlapping candidate matches deterministically:
   * - Prefer longer spans (so containing matches like EMAIL over embedded PAN,
   *   IPv6 over embedded IPv4, or +91 phone over 10-digit substring always win).
   * - Tie-break equal-length overlaps by TYPE_PRIORITY (EMAIL > CREDIT_CARD > PAN > IP > AADHAAR > PHONE).
   * - Tie-break remaining by earliest start index.
   * - Return non-overlapping matches sorted left-to-right by start offset.
   *
   * @param {Array<Object>} candidates
   * @returns {Array<Object>}
   */
  function resolveOverlaps(candidates) {
    if (candidates.length <= 1) {
      return candidates.slice();
    }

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
      let overlaps = false;
      for (let j = 0; j < accepted.length; j++) {
        const kept = accepted[j];
        if (cand.start < kept.end && cand.end > kept.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        accepted.push(cand);
      }
    }

    accepted.sort((a, b) => a.start - b.start);
    return accepted;
  }

  /**
   * Detect and validate all PII entities in the input text.
   *
   * @param {string} text
   * @param {Object} [options]
   * @param {Object<string, boolean>} [options.enabledTypes] Map of PII type -> boolean (all enabled by default)
   * @returns {{ matches: Array<Object>, rejectedCards: Array<Object> }}
   */
  function detect(text, options) {
    if (!text || typeof text !== 'string') {
      return { matches: [], rejectedCards: [] };
    }

    const enabled = Object.assign(
      {
        EMAIL: true,
        PHONE: true,
        IP: true,
        PAN: true,
        AADHAAR: true,
        CREDIT_CARD: true
      },
      options && options.enabledTypes ? options.enabledTypes : {}
    );

    const candidates = [];
    const rejectedCards = [];

    // 1. Emails
    if (enabled.EMAIL) {
      const hits = findRegexMatches(PATTERNS.EMAIL, text);
      for (const hit of hits) {
        if (Validators.isValidEmail(hit.value)) {
          candidates.push({
            type: 'EMAIL',
            subtype: 'Email',
            value: hit.value,
            start: hit.start,
            end: hit.end,
            canonical: Validators.canonicalize('EMAIL', hit.value),
            priority: TYPE_PRIORITY.EMAIL
          });
        }
      }
    }

    // 2. Credit Cards (with Luhn verification)
    if (enabled.CREDIT_CARD) {
      const hits = findRegexMatches(PATTERNS.CREDIT_CARD, text);
      for (const hit of hits) {
        // Avoid matching card-like substrings if the value contains mixed irregular punctuation
        if (Validators.isValidLuhn(hit.value)) {
          candidates.push({
            type: 'CREDIT_CARD',
            subtype: 'Luhn-Verified Card',
            value: hit.value,
            start: hit.start,
            end: hit.end,
            canonical: Validators.canonicalize('CREDIT_CARD', hit.value),
            priority: TYPE_PRIORITY.CREDIT_CARD
          });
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

    // 3. Indian PAN
    if (enabled.PAN) {
      const hits = findRegexMatches(PATTERNS.PAN, text);
      for (const hit of hits) {
        if (Validators.isValidPAN(hit.value)) {
          candidates.push({
            type: 'PAN',
            subtype: 'Indian PAN',
            value: hit.value,
            start: hit.start,
            end: hit.end,
            canonical: Validators.canonicalize('PAN', hit.value),
            priority: TYPE_PRIORITY.PAN
          });
        }
      }
    }

    // 4. IP Addresses (IPv6 & IPv4)
    if (enabled.IP) {
      const ipv6Hits = findRegexMatches(PATTERNS.IPV6, text);
      for (const hit of ipv6Hits) {
        let val = hit.value;
        let end = hit.end;
        // Trim a trailing single colon if followed by prose (e.g. "2001:db8::1:")
        if (val.endsWith(':') && !val.endsWith('::')) {
          val = val.slice(0, -1);
          end -= 1;
        }
        if (Validators.isValidIPv6(val)) {
          candidates.push({
            type: 'IP',
            subtype: 'IPv6',
            value: val,
            start: hit.start,
            end: end,
            canonical: Validators.canonicalize('IP', val, 'IPv6'),
            priority: TYPE_PRIORITY.IP + 1
          });
        }
      }

      const ipv4Hits = findRegexMatches(PATTERNS.IPV4, text);
      for (const hit of ipv4Hits) {
        if (Validators.isValidIPv4(hit.value)) {
          candidates.push({
            type: 'IP',
            subtype: 'IPv4',
            value: hit.value,
            start: hit.start,
            end: hit.end,
            canonical: Validators.canonicalize('IP', hit.value, 'IPv4'),
            priority: TYPE_PRIORITY.IP
          });
        }
      }
    }

    // 5. Indian Aadhaar
    if (enabled.AADHAAR) {
      const hits = findRegexMatches(PATTERNS.AADHAAR, text);
      for (const hit of hits) {
        if (Validators.isValidAadhaar(hit.value)) {
          candidates.push({
            type: 'AADHAAR',
            subtype: 'Indian Aadhaar',
            value: hit.value,
            start: hit.start,
            end: hit.end,
            canonical: Validators.canonicalize('AADHAAR', hit.value),
            priority: TYPE_PRIORITY.AADHAAR
          });
        }
      }
    }

    // 6. Phone Numbers (Indian & International)
    if (enabled.PHONE) {
      const phonePatterns = [
        PATTERNS.PHONE_INTL,
        PATTERNS.PHONE_INDIAN,
        PATTERNS.PHONE_FORMATTED
      ];
      for (const regex of phonePatterns) {
        const hits = findRegexMatches(regex, text);
        for (const hit of hits) {
          const check = Validators.validatePhone(hit.value);
          if (check.valid) {
            candidates.push({
              type: 'PHONE',
              subtype: check.subtype,
              value: hit.value,
              start: hit.start,
              end: hit.end,
              canonical: check.canonical,
              priority: TYPE_PRIORITY.PHONE
            });
          }
        }
      }
    }

    const matches = resolveOverlaps(candidates);

    // Filter out rejectedCards that overlapped with an accepted valid entity (e.g. an international phone)
    const filteredRejectedCards = rejectedCards.filter((rc) =>
      !matches.some((m) => rc.start < m.end && rc.end > m.start)
    );

    return {
      matches,
      rejectedCards: filteredRejectedCards
    };
  }

  const Detector = {
    ALL_TYPES,
    TYPE_PRIORITY,
    detect,
    resolveOverlaps
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = Detector;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.Detector = Detector;
  }
})(typeof window !== 'undefined' ? window : globalThis);

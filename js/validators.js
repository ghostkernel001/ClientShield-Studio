/**
 * validators.js
 * Pure, zero-dependency PII validation and canonicalization utilities.
 * Executes 100% client-side (also exports via CommonJS for automated testing).
 */
(function (root) {
  'use strict';

  const INVALID_PHONE = Object.freeze({ valid: false, subtype: '', canonical: '' });

  const MIN_CARD_DIGITS = 13;
  const MAX_CARD_DIGITS = 19;
  const MAX_EMAIL_LENGTH = 254;
  const MAX_LOCAL_LENGTH = 64;
  const MAX_DOMAIN_LENGTH = 253;
  const MAX_LABEL_LENGTH = 63;
  const IPV6_GROUP_COUNT = 8;

  /**
   * Strip all non-digit characters from a string.
   * @param {string} str
   * @returns {string}
   */
  function digitsOnly(str) {
    return typeof str === 'string' ? str.replace(/\D/g, '') : '';
  }

  /**
   * Luhn algorithm (mod 10) verification for payment card numbers (13-19 digits).
   * Rejects numbers starting with 0 and all-zero sequences.
   * @param {string} raw
   * @returns {boolean}
   */
  function isValidLuhn(raw) {
    const digits = digitsOnly(raw);
    if (digits.length < MIN_CARD_DIGITS || digits.length > MAX_CARD_DIGITS) return false;
    if (digits[0] === '0' || /^0+$/.test(digits)) return false;

    let sum = 0;
    let shouldDouble = false;

    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = digits.charCodeAt(i) - 48;
      if (digit < 0 || digit > 9) return false;
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }

    return sum % 10 === 0;
  }

  /**
   * Validate Indian PAN: 5 uppercase letters + 4 digits + 1 uppercase letter.
   * @param {string} value
   * @returns {boolean}
   */
  function isValidPAN(value) {
    return typeof value === 'string' && /^[A-Z]{5}[0-9]{4}[A-Z]$/.test(value);
  }

  /**
   * Validate Indian Aadhaar: 12 digits with optional consistent 4-4-4 space/hyphen grouping,
   * rejecting leading 0 or 1.
   * @param {string} raw
   * @returns {boolean}
   */
  function isValidAadhaar(raw) {
    if (typeof raw !== 'string') return false;
    if (!/^[2-9]\d{3}(?:([ -])\d{4}\1\d{4}|\d{8})$/.test(raw)) return false;
    const digits = digitsOnly(raw);
    return digits.length === 12 && digits[0] >= '2' && digits[0] <= '9';
  }

  /**
   * Validate RFC-aligned Email address structure beyond regex extraction.
   * @param {string} value
   * @returns {boolean}
   */
  function isValidEmail(value) {
    if (typeof value !== 'string' || !value || value.length > MAX_EMAIL_LENGTH) return false;
    const atIndex = value.indexOf('@');
    if (atIndex <= 0 || atIndex !== value.lastIndexOf('@')) return false;

    const local = value.slice(0, atIndex);
    const domain = value.slice(atIndex + 1);

    if (local.length > MAX_LOCAL_LENGTH || domain.length < 3 || domain.length > MAX_DOMAIN_LENGTH) {
      return false;
    }
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
    if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return false;

    const labels = domain.split('.');
    if (labels.length < 2) return false;

    const tld = labels[labels.length - 1];
    if (!/^[A-Za-z]{2,24}$/.test(tld)) return false;

    return labels.every(
      (label) =>
        label.length > 0 &&
        label.length <= MAX_LABEL_LENGTH &&
        !label.startsWith('-') &&
        !label.endsWith('-') &&
        /^[A-Za-z0-9-]+$/.test(label)
    );
  }

  /**
   * Validate IPv4 address (4 decimal octets 0-255, no leading zeros).
   * @param {string} value
   * @returns {boolean}
   */
  function isValidIPv4(value) {
    if (typeof value !== 'string') return false;
    const parts = value.split('.');
    if (parts.length !== 4) return false;
    return parts.every((part) => {
      if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
      const num = Number(part);
      return num >= 0 && num <= 255;
    });
  }

  /**
   * Validate IPv6 address (RFC 4291: full, compressed ::, and IPv4-mapped forms).
   * Rejects timestamps (12:34:56), MAC addresses (6 groups), and bare "::".
   * @param {string} value
   * @returns {boolean}
   */
  function isValidIPv6(value) {
    if (typeof value !== 'string' || !value.includes(':') || value.includes(':::')) return false;
    if (!/[0-9a-fA-F]/.test(value)) return false;

    const hasSingleEdgeColon =
      (value.startsWith(':') && !value.startsWith('::')) ||
      (value.endsWith(':') && !value.endsWith('::'));
    if (hasSingleEdgeColon) return false;

    const doubleColonParts = value.split('::');
    if (doubleColonParts.length > 2) return false;

    const hasCompression = doubleColonParts.length === 2;
    const leftGroups = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const rightGroups = hasCompression && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const allGroups = hasCompression ? leftGroups.concat(rightGroups) : leftGroups;

    let groupCount = 0;
    for (let i = 0; i < allGroups.length; i++) {
      const group = allGroups[i];
      const isLast = i === allGroups.length - 1;
      if (isLast && group.includes('.')) {
        if (!isValidIPv4(group)) return false;
        groupCount += 2;
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return false;
        groupCount += 1;
      }
    }

    return hasCompression ? groupCount < IPV6_GROUP_COUNT : groupCount === IPV6_GROUP_COUNT;
  }

  /**
   * Expand one side of a split IPv6 string into 4-char lowercase hex groups.
   * @param {string} segment
   * @returns {string[]}
   */
  function expandIPv6Segment(segment) {
    if (!segment) return [];
    const expanded = [];
    const groups = segment.split(':');
    for (let i = 0; i < groups.length; i++) {
      const group = groups[i];
      if (group.includes('.')) {
        const octets = group.split('.').map(Number);
        const hi = ((octets[0] << 8) | octets[1]).toString(16).padStart(4, '0');
        const lo = ((octets[2] << 8) | octets[3]).toString(16).padStart(4, '0');
        expanded.push(hi, lo);
      } else {
        expanded.push(group.padStart(4, '0'));
      }
    }
    return expanded;
  }

  /**
   * Expand a valid IPv6 address into canonical 8-group lowercase form
   * so equivalent notations (e.g., 2001:0db8::1 and 2001:db8::1) map consistently.
   * @param {string} value
   * @returns {string}
   */
  function canonicalizeIPv6(value) {
    const parts = value.toLowerCase().split('::');
    if (parts.length === 1) {
      return expandIPv6Segment(parts[0]).join(':');
    }
    const left = expandIPv6Segment(parts[0]);
    const right = expandIPv6Segment(parts[1]);
    const missing = Math.max(0, IPV6_GROUP_COUNT - left.length - right.length);
    return left.concat(new Array(missing).fill('0000'), right).join(':');
  }

  /**
   * Check phone punctuation hygiene (balanced parens, no repeated separators, not a date).
   * @param {string} trimmed
   * @returns {boolean}
   */
  function hasValidPhoneSyntax(trimmed) {
    const openParens = (trimmed.match(/\(/g) || []).length;
    const closeParens = (trimmed.match(/\)/g) || []).length;
    if (openParens !== closeParens || openParens > 1) return false;
    if (openParens === 1 && !/\(\d{1,5}\)/.test(trimmed)) return false;
    if (/[-.\s]{2,}/.test(trimmed)) return false;
    if (/^\d{4}[-./]\d{2}[-./]\d{2}$/.test(trimmed) || /^\d{2}[-./]\d{2}[-./]\d{4}$/.test(trimmed)) {
      return false;
    }
    return true;
  }

  /**
   * Match Indian mobile formats (+91, 0091, 91-, 0, or 10-digit [6-9]XXXXXXXXX).
   * @param {string} trimmed
   * @param {string} digits
   * @returns {{ valid: boolean, subtype: string, canonical: string } | null}
   */
  function matchIndianMobile(trimmed, digits) {
    const strippedParens = trimmed.replace(/[()]/g, '');
    const isIndianShape =
      /^(?:\+91[-.\s]?|0091[-.\s]?|91[-.\s]|0)?[6-9]\d{9}$/.test(strippedParens) ||
      /^(?:\+91|0091|91|0)?[-.\s]?[6-9]\d{2,4}[-.\s]?\d{3,5}(?:[-.\s]?\d{2,4})?$/.test(strippedParens);

    if (!isIndianShape) return null;

    if (digits.length === 10 && /^[6-9]\d{9}$/.test(digits)) {
      return { valid: true, subtype: 'Indian Mobile', canonical: `+91${digits}` };
    }
    if (digits.length === 11 && digits.startsWith('0') && /^[6-9]\d{9}$/.test(digits.slice(1))) {
      return { valid: true, subtype: 'Indian Mobile', canonical: `+91${digits.slice(1)}` };
    }
    if (
      digits.length === 12 &&
      digits.startsWith('91') &&
      /^[6-9]\d{9}$/.test(digits.slice(2)) &&
      /^(?:\+91|91[-.\s])/.test(trimmed)
    ) {
      return { valid: true, subtype: 'Indian Mobile', canonical: `+${digits}` };
    }
    if (digits.length === 14 && digits.startsWith('0091') && /^[6-9]\d{9}$/.test(digits.slice(4))) {
      return { valid: true, subtype: 'Indian Mobile', canonical: `+91${digits.slice(4)}` };
    }
    return null;
  }

  /**
   * Validate phone number (Indian +91 / 10-digit mobile and international E.164-like formats).
   * @param {string} raw
   * @returns {{ valid: boolean, subtype: string, canonical: string }}
   */
  function validatePhone(raw) {
    if (typeof raw !== 'string') return INVALID_PHONE;
    const trimmed = raw.trim();
    if (!trimmed || !hasValidPhoneSyntax(trimmed)) return INVALID_PHONE;

    const digits = digitsOnly(trimmed);

    const indianResult = matchIndianMobile(trimmed, digits);
    if (indianResult) return indianResult;

    // International format starting with "+" or "00" (E.164: 8-15 digits)
    if (trimmed.startsWith('+') || trimmed.startsWith('00')) {
      const e164Digits = trimmed.startsWith('00') ? digits.slice(2) : digits;
      if (e164Digits.length >= 8 && e164Digits.length <= 15 && e164Digits[0] !== '0') {
        const isIndian = e164Digits.startsWith('91') && e164Digits.length === 12;
        return {
          valid: true,
          subtype: isIndian ? 'Indian' : 'International',
          canonical: `+${e164Digits}`
        };
      }
      return INVALID_PHONE;
    }

    // Formatted North American / International without leading "+" (e.g., (555) 234-5678)
    if (/^(?:1[-.\s])?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}$/.test(trimmed)) {
      const normalized = digits.length === 10 ? `+1${digits}` : `+${digits}`;
      return { valid: true, subtype: 'International', canonical: normalized };
    }

    return INVALID_PHONE;
  }

  /**
   * Compute canonical value used for consistent pseudonymization across formatting variants.
   * @param {string} type
   * @param {string} value
   * @param {string} [subtype]
   * @returns {string}
   */
  function canonicalize(type, value, subtype) {
    switch (type) {
      case 'EMAIL':
        return value.toLowerCase();
      case 'CREDIT_CARD':
      case 'AADHAAR':
        return digitsOnly(value);
      case 'PAN':
        return value.toUpperCase();
      case 'IP':
        return subtype === 'IPv6' ? canonicalizeIPv6(value) : value;
      case 'PHONE': {
        const res = validatePhone(value);
        return res.valid ? res.canonical : digitsOnly(value);
      }
      default:
        return value;
    }
  }

  const Validators = Object.freeze({
    digitsOnly,
    isValidLuhn,
    isValidPAN,
    isValidAadhaar,
    isValidEmail,
    isValidIPv4,
    isValidIPv6,
    canonicalizeIPv6,
    validatePhone,
    canonicalize
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = Validators;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.Validators = Validators;
  }
})(typeof window !== 'undefined' ? window : globalThis);

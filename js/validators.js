/**
 * validators.js
 * Pure, zero-dependency PII validation & canonicalization utilities.
 * Runs 100% client-side (also compatible with Node.js for automated testing).
 */
(function (root) {
  'use strict';

  /**
   * Strip all non-digit characters from a string.
   * @param {string} str
   * @returns {string}
   */
  function digitsOnly(str) {
    return str.replace(/\D/g, '');
  }

  /**
   * Luhn algorithm (mod 10) verification for payment card numbers (13-19 digits).
   * Rejects all-zero sequences and numbers starting with 0.
   * @param {string} raw
   * @returns {boolean}
   */
  function isValidLuhn(raw) {
    const digits = digitsOnly(raw);
    if (digits.length < 13 || digits.length > 19) return false;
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
   * Example: ABCDE1234F
   * @param {string} value
   * @returns {boolean}
   */
  function isValidPAN(value) {
    return /^[A-Z]{5}[0-9]{4}[A-Z]$/.test(value);
  }

  /**
   * Validate Indian Aadhaar: 12 digits, optional consistent spaces or hyphens (4-4-4),
   * avoiding leading 0 or 1.
   * @param {string} raw
   * @returns {boolean}
   */
  function isValidAadhaar(raw) {
    if (!/^[2-9]\d{3}(?:([ -])\d{4}\1\d{4}|\d{8})$/.test(raw)) {
      return false;
    }
    const digits = digitsOnly(raw);
    if (digits.length !== 12) return false;
    // Avoid trivial all-same-digit sequences like 2222 2222 2222? Keep valid if numeric unless leading 0/1.
    return digits[0] >= '2' && digits[0] <= '9';
  }

  /**
   * Validate Email address structure beyond basic regex.
   * @param {string} value
   * @returns {boolean}
   */
  function isValidEmail(value) {
    if (!value || value.length > 254) return false;
    const atIndex = value.indexOf('@');
    if (atIndex <= 0 || atIndex !== value.lastIndexOf('@')) return false;

    const local = value.slice(0, atIndex);
    const domain = value.slice(atIndex + 1);

    if (local.length > 64 || domain.length < 3 || domain.length > 253) return false;
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
    if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return false;

    const labels = domain.split('.');
    if (labels.length < 2) return false;

    const tld = labels[labels.length - 1];
    if (!/^[A-Za-z]{2,24}$/.test(tld)) return false;

    for (let i = 0; i < labels.length; i++) {
      const label = labels[i];
      if (!label || label.length > 63) return false;
      if (label.startsWith('-') || label.endsWith('-')) return false;
      if (!/^[A-Za-z0-9-]+$/.test(label)) return false;
    }

    return true;
  }

  /**
   * Validate IPv4 address (4 decimal octets 0-255, no leading zeros).
   * @param {string} value
   * @returns {boolean}
   */
  function isValidIPv4(value) {
    const parts = value.split('.');
    if (parts.length !== 4) return false;
    for (let i = 0; i < 4; i++) {
      const part = parts[i];
      if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
      const num = Number(part);
      if (num < 0 || num > 255) return false;
    }
    return true;
  }

  /**
   * Validate IPv6 address (RFC 4291: full, compressed ::, and IPv4-mapped forms).
   * Rejects timestamps (12:34:56), MAC addresses (6 groups), and bare "::".
   * @param {string} value
   * @returns {boolean}
   */
  function isValidIPv6(value) {
    if (!value || value.indexOf(':') === -1) return false;
    if (value.includes(':::')) return false;
    // Must contain at least one hex digit so bare "::" in prose isn't flagged.
    if (!/[0-9a-fA-F]/.test(value)) return false;

    // Reject single leading or trailing colon (e.g. ":1:2" or "1:2:")
    if ((value.startsWith(':') && !value.startsWith('::')) ||
        (value.endsWith(':') && !value.endsWith('::'))) {
      return false;
    }

    const doubleColonParts = value.split('::');
    if (doubleColonParts.length > 2) return false;

    const hasCompression = doubleColonParts.length === 2;
    const leftGroups = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const rightGroups = hasCompression
      ? (doubleColonParts[1] ? doubleColonParts[1].split(':') : [])
      : [];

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

    if (hasCompression) {
      return groupCount < 8;
    }
    return groupCount === 8;
  }

  /**
   * Expand a valid IPv6 address into a canonical 8-group lowercase form
   * so equivalent notations (e.g., 2001:0db8::1 and 2001:db8::1) map consistently.
   * @param {string} value
   * @returns {string}
   */
  function canonicalizeIPv6(value) {
    const lower = value.toLowerCase();
    const parts = lower.split('::');
    const parseSide = (str) => {
      if (!str) return [];
      const groups = str.split(':');
      const expanded = [];
      for (let i = 0; i < groups.length; i++) {
        const g = groups[i];
        if (g.includes('.')) {
          const octets = g.split('.').map(Number);
          const hi = ((octets[0] << 8) | octets[1]).toString(16).padStart(4, '0');
          const lo = ((octets[2] << 8) | octets[3]).toString(16).padStart(4, '0');
          expanded.push(hi, lo);
        } else {
          expanded.push(g.padStart(4, '0'));
        }
      }
      return expanded;
    };

    if (parts.length === 1) {
      return parseSide(parts[0]).join(':');
    }

    const left = parseSide(parts[0]);
    const right = parseSide(parts[1]);
    const missing = Math.max(0, 8 - left.length - right.length);
    const zeros = new Array(missing).fill('0000');
    return left.concat(zeros, right).join(':');
  }

  /**
   * Validate phone number (Indian +91 / 10-digit mobile and international E.164-like formats).
   * Filters out dates, version strings, IP addresses, and unbalanced punctuation.
   * @param {string} raw
   * @returns {{ valid: boolean, subtype: string, canonical: string }}
   */
  function validatePhone(raw) {
    const trimmed = raw.trim();
    if (!trimmed) return { valid: false, subtype: '', canonical: '' };

    // Check balanced parentheses
    const openParens = (trimmed.match(/\(/g) || []).length;
    const closeParens = (trimmed.match(/\)/g) || []).length;
    if (openParens !== closeParens || openParens > 1) {
      return { valid: false, subtype: '', canonical: '' };
    }
    if (openParens === 1 && !/\(\d{1,5}\)/.test(trimmed)) {
      return { valid: false, subtype: '', canonical: '' };
    }

    // Disallow consecutive separators like "--" or "  " or ".-"
    if (/[-.\s]{2,}/.test(trimmed)) {
      return { valid: false, subtype: '', canonical: '' };
    }

    // Reject ISO-like dates such as 2026-11-27 or 27-11-2026
    if (/^\d{4}[-./]\d{2}[-./]\d{2}$/.test(trimmed) || /^\d{2}[-./]\d{2}[-./]\d{4}$/.test(trimmed)) {
      return { valid: false, subtype: '', canonical: '' };
    }

    const digits = digitsOnly(trimmed);

    // Case 1: Indian mobile with +91, 91, or 0 prefix, or bare 10-digit mobile [6-9]XXXXXXXXX
    if (/^(?:\+91[-.\s]?|0091[-.\s]?|91[-.\s]|0)?[6-9]\d{9}$/.test(trimmed.replace(/[()]/g, '')) ||
        /^(?:\+91|0091|91|0)?[-.\s]?[6-9]\d{2,4}[-.\s]?\d{3,5}(?:[-.\s]?\d{2,4})?$/.test(trimmed.replace(/[()]/g, ''))) {
      if (digits.length === 10 && /^[6-9]\d{9}$/.test(digits)) {
        return { valid: true, subtype: 'Indian Mobile', canonical: '+91' + digits };
      }
      if (digits.length === 11 && digits.startsWith('0') && /^[6-9]\d{9}$/.test(digits.slice(1))) {
        return { valid: true, subtype: 'Indian Mobile', canonical: '+91' + digits.slice(1) };
      }
      if (digits.length === 12 && digits.startsWith('91') && /^[6-9]\d{9}$/.test(digits.slice(2))) {
        // Require explicit prefix (+91, 91-, 91 ) so raw 12-digit Aadhaar starting with 91 isn't stolen
        if (/^(?:\+91|91[-.\s])/.test(trimmed)) {
          return { valid: true, subtype: 'Indian Mobile', canonical: '+' + digits };
        }
      }
      if (digits.length === 14 && digits.startsWith('0091') && /^[6-9]\d{9}$/.test(digits.slice(4))) {
        return { valid: true, subtype: 'Indian Mobile', canonical: '+91' + digits.slice(4) };
      }
    }

    // Case 2: International format starting with "+" or "00"
    if (trimmed.startsWith('+') || trimmed.startsWith('00')) {
      const e164Digits = trimmed.startsWith('00') ? digits.slice(2) : digits;
      // E.164: 7-15 digits; require at least 8 digits to avoid short numeric codes
      if (e164Digits.length >= 8 && e164Digits.length <= 15 && e164Digits[0] !== '0') {
        const isIndian = e164Digits.startsWith('91') && e164Digits.length === 12;
        return {
          valid: true,
          subtype: isIndian ? 'Indian' : 'International',
          canonical: '+' + e164Digits
        };
      }
      return { valid: false, subtype: '', canonical: '' };
    }

    // Case 3: Formatted North American / International without leading "+"
    // e.g. (555) 234-5678, 555-234-5678, 1-800-555-0199, 555.234.5678
    if (/^(?:1[-.\s])?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}$/.test(trimmed)) {
      const normalized = digits.length === 10 ? '+1' + digits : '+' + digits;
      return { valid: true, subtype: 'International', canonical: normalized };
    }

    return { valid: false, subtype: '', canonical: '' };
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

  const Validators = {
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
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = Validators;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.Validators = Validators;
  }
})(typeof window !== 'undefined' ? window : globalThis);

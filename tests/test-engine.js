/**
 * Automated verification suite for the client-side ClientShield Studio engine.
 * Run via: node tests/test-engine.js
 */
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const Validators = require('../js/validators');
const Detector = require('../js/detector');
const Redactor = require('../js/redactor');
const IOHelpers = require('../js/io-helpers');
const ThemeManager = require('../js/theme');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  FAIL  ${name}`);
    console.error(`        ${err.message}`);
  }
}

console.log('\n=== 1. Validator Unit Tests ===');

test('Luhn accepts valid 13, 15, 16, and 19 digit cards', () => {
  assert.strictEqual(Validators.isValidLuhn('4532-0151-1283-0366'), true);  // 16-digit Visa
  assert.strictEqual(Validators.isValidLuhn('4532 0151 1283 0366'), true);
  assert.strictEqual(Validators.isValidLuhn('3782 822463 10005'), true);    // 15-digit Amex
  assert.strictEqual(Validators.isValidLuhn('4111111111119'), true);        // 13-digit Visa (Luhn valid)
  assert.strictEqual(Validators.isValidLuhn('6221260000000000001'), true);  // 19-digit UnionPay (Luhn valid)
});

test('Luhn rejects invalid 16-digit numbers and all-zeros', () => {
  assert.strictEqual(Validators.isValidLuhn('1234-5678-9012-3456'), false);
  assert.strictEqual(Validators.isValidLuhn('9999888877776666'), false);
  assert.strictEqual(Validators.isValidLuhn('4532-0151-1283-0367'), false);
  assert.strictEqual(Validators.isValidLuhn('0000000000000000'), false);
  assert.strictEqual(Validators.isValidLuhn('123456789012'), false);        // 12 digits too short
});

test('Indian PAN enforces 5 uppercase + 4 digits + 1 uppercase', () => {
  assert.strictEqual(Validators.isValidPAN('ABCDE1234F'), true);
  assert.strictEqual(Validators.isValidPAN('abcde1234f'), false);
  assert.strictEqual(Validators.isValidPAN('ABCD12345F'), false);
  assert.strictEqual(Validators.isValidPAN('ABCDE12345'), false);
});

test('Indian Aadhaar accepts 12 digits [2-9] with spaces/hyphens and rejects leading 0/1', () => {
  assert.strictEqual(Validators.isValidAadhaar('2345 6789 0123'), true);
  assert.strictEqual(Validators.isValidAadhaar('2345-6789-0123'), true);
  assert.strictEqual(Validators.isValidAadhaar('987654321098'), true);
  assert.strictEqual(Validators.isValidAadhaar('0123 4567 8901'), false);
  assert.strictEqual(Validators.isValidAadhaar('1234-5678-9012'), false);
  assert.strictEqual(Validators.isValidAadhaar('098765432109'), false);
});

test('IPv4 and IPv6 validators accept valid forms and reject timestamps/MACs/bad octets', () => {
  assert.strictEqual(Validators.isValidIPv4('192.168.1.45'), true);
  assert.strictEqual(Validators.isValidIPv4('0.0.0.0'), true);
  assert.strictEqual(Validators.isValidIPv4('256.1.1.1'), false);
  assert.strictEqual(Validators.isValidIPv4('01.2.3.4'), false);

  assert.strictEqual(Validators.isValidIPv6('2001:0db8:85a3:0000:0000:8a2e:0370:7334'), true);
  assert.strictEqual(Validators.isValidIPv6('2001:db8::1'), true);
  assert.strictEqual(Validators.isValidIPv6('::1'), true);
  assert.strictEqual(Validators.isValidIPv6('::ffff:192.0.2.128'), true);
  assert.strictEqual(Validators.isValidIPv6('10:35:35'), false);
  assert.strictEqual(Validators.isValidIPv6('00:1A:2B:3C:4D:5E'), false);
  assert.strictEqual(Validators.isValidIPv6('::'), false);
});

console.log('\n=== 2. Detection & Overlap Resolution Tests ===');

test('Detects emails cleanly without capturing trailing sentence period', () => {
  const { matches } = Detector.detect('Reach me at john.doe+work@sub.example.co.in.');
  assert.strictEqual(matches.length, 1);
  assert.strictEqual(matches[0].type, 'EMAIL');
  assert.strictEqual(matches[0].value, 'john.doe+work@sub.example.co.in');
});

test('Detects Indian +91 / 10-digit mobile and international phones without flagging dates', () => {
  const input = 'Date: 2026-11-27. Call +91 98765 43210, 9876543210, +1 (415) 555-2671, or +44 20 7946 0958.';
  const { matches } = Detector.detect(input);
  assert.strictEqual(matches.length, 4);
  assert.deepStrictEqual(
    matches.map((m) => [m.type, m.value]),
    [
      ['PHONE', '+91 98765 43210'],
      ['PHONE', '9876543210'],
      ['PHONE', '+1 (415) 555-2671'],
      ['PHONE', '+44 20 7946 0958']
    ]
  );
});

test('Random 16-digit non-Luhn numbers are NOT flagged as cards, Aadhaar, or phones', () => {
  const input = 'Order Ref: 1234 5678 9012 3456 | Tracking IDs: 1234-5678-9012-3456, 2345 6789 0123 4567, and 9999888877776666.';
  const { matches, rejectedCards } = Detector.detect(input);
  assert.strictEqual(matches.length, 0, `Expected 0 matches, got ${JSON.stringify(matches)}`);
  assert.strictEqual(rejectedCards.length, 4);
});

test('Overlap: Email containing PAN-like local part resolves strictly to EMAIL', () => {
  const { matches } = Detector.detect('Email: ABCDE1234F@company.org and 9876543210@mail.com');
  assert.strictEqual(matches.length, 2);
  assert.deepStrictEqual(matches.map((m) => m.type), ['EMAIL', 'EMAIL']);
  assert.strictEqual(matches[0].value, 'ABCDE1234F@company.org');
  assert.strictEqual(matches[1].value, '9876543210@mail.com');
});

test('Overlap: IPv4-mapped IPv6 resolves strictly to single IPv6 match', () => {
  const { matches } = Detector.detect('Mapped host ::ffff:192.0.2.128 and v1.2.3.4 (not IP) and 10.0.0.1.');
  assert.strictEqual(matches.length, 2);
  assert.strictEqual(matches[0].type, 'IP');
  assert.strictEqual(matches[0].subtype, 'IPv6');
  assert.strictEqual(matches[0].value, '::ffff:192.0.2.128');
  assert.strictEqual(matches[1].type, 'IP');
  assert.strictEqual(matches[1].subtype, 'IPv4');
  assert.strictEqual(matches[1].value, '10.0.0.1');
});

test('Invalid Aadhaar starting with 0 or 1 is ignored while valid Aadhaar is caught', () => {
  const { matches } = Detector.detect('Bad: 0123 4567 8901, 1234-5678-9012. Good: 2345 6789 0123, 8765-4321-0987.');
  assert.strictEqual(matches.length, 2);
  assert.deepStrictEqual(matches.map((m) => m.value), ['2345 6789 0123', '8765-4321-0987']);
});

console.log('\n=== 3. Three Redaction Modes Tests ===');

const MULTI_ENTITY_TEXT =
  'User john.doe@example.com (also JOHN.DOE@example.com) paid with 4532-0151-1283-0366 ' +
  '(repeat: 4532 0151 1283 0366), PAN ABCDE1234F, Aadhaar 2345 6789 0123, ' +
  'phone +91 98765 43210 / 9876543210, IP 192.168.1.45 and 2001:0db8::1 / 2001:db8::1.';

test('Mode 1: Full Mask replaces every entity with typed [REDACTED_<TYPE>] tags', () => {
  const res = Redactor.redact(MULTI_ENTITY_TEXT, { mode: 'full' });
  assert.strictEqual(res.matches.length, 11);
  assert.strictEqual(res.output.includes('john.doe@example.com'), false);
  assert.strictEqual(res.output.includes('4532'), false);
  assert.strictEqual(res.output.includes('ABCDE1234F'), false);
  assert.strictEqual((res.output.match(/\[REDACTED_[A-Z]+\]/g) || []).length, 11);
  assert.ok(res.output.includes('[REDACTED_EMAIL]'));
  assert.ok(res.output.includes('[REDACTED_CARD]'));
  assert.ok(res.output.includes('[REDACTED_PAN]'));
  assert.ok(res.output.includes('[REDACTED_AADHAAR]'));
  assert.ok(res.output.includes('[REDACTED_PHONE]'));
  assert.ok(res.output.includes('[REDACTED_IP]'));
});

test('Mode 2: Partial Mask retains minimal context per entity type', () => {
  const res = Redactor.redact(MULTI_ENTITY_TEXT, { mode: 'partial' });
  assert.ok(res.output.includes('j***@example.com'), res.output);
  assert.ok(res.output.includes('XXXX-XXXX-XXXX-0366'), res.output);
  assert.ok(res.output.includes('XXXX XXXX XXXX 0366'), res.output);
  assert.ok(res.output.includes('XXXXXX234F'), res.output);
  assert.ok(res.output.includes('XXXX XXXX 0123'), res.output);
  assert.ok(res.output.includes('+91 XXXXX X3210'), res.output);
  assert.ok(res.output.includes('XXXXXX3210'), res.output);
  assert.ok(res.output.includes('192.168.XXX.XXX'), res.output);
  assert.ok(res.output.includes('2001:XXXX:XXXX:XXXX'), res.output);
});

test('Mode 3: Consistent Pseudonymization maps identical canonical values to identical tokens', () => {
  const text =
    'A: john@acme.com, B: jane@acme.com, C: JOHN@acme.com | ' +
    'Card1: 4532-0151-1283-0366, Card2: 4532 0151 1283 0366 | ' +
    'Phone1: +91 98765 43210, Phone2: 9876543210 | ' +
    'IP1: 2001:0db8::1, IP2: 2001:db8::1';

  const res = Redactor.redact(text, { mode: 'pseudonym' });
  assert.strictEqual(
    res.output,
    'A: EMAIL_01, B: EMAIL_02, C: EMAIL_01 | ' +
    'Card1: CARD_01, Card2: CARD_01 | ' +
    'Phone1: PHONE_01, Phone2: PHONE_01 | ' +
    'IP1: IP_01, IP2: IP_01'
  );
  assert.strictEqual(res.pseudonymMap.length, 5);
});

test('Edge cases: empty, whitespace, null, and undefined inputs are handled safely', () => {
  for (const val of ['', '   ', null, undefined]) {
    const det = Detector.detect(val);
    assert.deepStrictEqual(det, { matches: [], rejectedCards: [] });
    const red = Redactor.redact(val, { mode: 'full' });
    assert.strictEqual(red.output, typeof val === 'string' ? val : '');
    assert.strictEqual(red.counts.TOTAL, 0);
  }
});

test('Selective detector toggles skip disabled PII categories', () => {
  const text = 'Email john@acme.com, PAN ABCDE1234F, Card 4532-0151-1283-0366';
  const res = Redactor.redact(text, {
    mode: 'full',
    enabledTypes: { EMAIL: false, PAN: true, CREDIT_CARD: false }
  });
  assert.strictEqual(res.matches.length, 1);
  assert.strictEqual(res.matches[0].type, 'PAN');
  assert.ok(res.output.includes('john@acme.com'));
  assert.ok(res.output.includes('[REDACTED_PAN]'));
  assert.ok(res.output.includes('4532-0151-1283-0366'));
});

test('Partial Mask edge cases: unformatted card, compact +91 phone, short email, and ::1 IPv6', () => {
  const text = 'a@b.co | 4532015112830366 | +919876543210 | ::1';
  const res = Redactor.redact(text, { mode: 'partial' });
  assert.strictEqual(res.output, 'a***@b.co | XXXX-XXXX-XXXX-0366 | +91XXXXXX3210 | ::XXXX');
});

test('Adjacent non-overlapping entities are all detected and reconstructed accurately', () => {
  const text = 'a@b.co,9876543210,ABCDE1234F';
  const res = Redactor.redact(text, { mode: 'pseudonym' });
  assert.strictEqual(res.output, 'EMAIL_01,PHONE_01,PAN_01');
  assert.strictEqual(res.matches.length, 3);
});

test('IOHelpers edge cases: paths, extensionless filenames, and empty prompt logs', () => {
  assert.deepStrictEqual(IOHelpers.parseFilename('C:\\fakepath\\Report 2026.CSV'), {
    baseName: 'Report 2026',
    ext: '.csv',
    originalName: 'Report 2026.CSV'
  });
  assert.strictEqual(IOHelpers.buildSanitizedFilename('Report 2026.CSV').filename, 'Report_2026_sanitized.csv');
  assert.strictEqual(IOHelpers.buildSanitizedFilename('noextension').filename, 'sanitized_output.txt');
  const emptyMd = IOHelpers.formatPromptLogMarkdown([], new Date('2026-11-27T05:00:00.000Z'));
  assert.ok(emptyMd.includes('_No prompts recorded yet._'));
});

console.log('\n=== 4. File I/O & Prompt Log Export Tests ===');

test('File Upload Helper validates .txt/.csv and generates sanitized download names', () => {
  assert.strictEqual(IOHelpers.isSupportedUploadFile('customers.csv'), true);
  assert.strictEqual(IOHelpers.isSupportedUploadFile('NOTES.TXT'), true);
  assert.strictEqual(IOHelpers.isSupportedUploadFile('report.pdf'), false);
  assert.deepStrictEqual(IOHelpers.buildSanitizedFilename('customers.csv'), {
    filename: 'customers_sanitized.csv',
    mimeType: 'text/csv;charset=utf-8'
  });
  assert.deepStrictEqual(IOHelpers.buildSanitizedFilename('notes.txt'), {
    filename: 'notes_sanitized.txt',
    mimeType: 'text/plain;charset=utf-8'
  });
  assert.deepStrictEqual(IOHelpers.buildSanitizedFilename(null), {
    filename: 'sanitized_output.txt',
    mimeType: 'text/plain;charset=utf-8'
  });
});

test('Prompt Log Markdown Export formats entries cleanly', () => {
  const md = IOHelpers.formatPromptLogMarkdown(
    [{ title: 'Initial Build', timestamp: 'Day 1', prompt: 'Build PII tool\nWith Luhn check', notes: 'Done' }],
    new Date('2026-11-27T05:00:00.000Z')
  );
  assert.ok(md.includes('# Prompt Log — ClientShield Studio'));
  assert.ok(md.includes('PromptWars x NIAT_Pune'));
  assert.ok(md.includes('## Prompt 1: Initial Build'));
  assert.ok(md.includes('> Build PII tool\n> With Luhn check'));
  assert.ok(md.includes('**Notes:** Done'));
});

test('Theme Manager defines Security Dark Mode (default) and Clean Privacy Light Mode palettes', () => {
  assert.strictEqual(ThemeManager.STORAGE_KEY, 'clientshield_studio_theme_v1');
  assert.strictEqual(ThemeManager.normalizeTheme('invalid'), 'dark');
  assert.strictEqual(ThemeManager.getPalette('dark').name, 'Security Dark Mode');
  assert.strictEqual(ThemeManager.getPalette('light').name, 'Clean Privacy Light Mode');
  assert.strictEqual(ThemeManager.getPalette('dark').core[0].hex, '#0B1120');
  assert.strictEqual(ThemeManager.getPalette('light').core[0].hex, '#F8FAFC');
  assert.strictEqual(ThemeManager.getPalette('dark').pii.length, 6);
  assert.strictEqual(ThemeManager.getPalette('light').pii.length, 6);
});

console.log('\n=== 5. Zero External Requests Static Audit ===');

test('Source files contain zero external URLs or network API calls', () => {
  const files = [
    path.join(__dirname, '..', 'index.html'),
    path.join(__dirname, '..', 'styles.css'),
    path.join(__dirname, '..', 'js', 'theme.js'),
    path.join(__dirname, '..', 'js', 'validators.js'),
    path.join(__dirname, '..', 'js', 'detector.js'),
    path.join(__dirname, '..', 'js', 'redactor.js'),
    path.join(__dirname, '..', 'js', 'io-helpers.js'),
    path.join(__dirname, '..', 'js', 'app.js')
  ];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    assert.strictEqual(/https?:\/\//i.test(content), false, `Found external URL in ${file}`);
    assert.strictEqual(/\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/i.test(content), false, `Found network API in ${file}`);
  }
});

console.log(`\nResults: ${passed} passed, ${failed} failed.\n`);
process.exit(failed > 0 ? 1 : 0);

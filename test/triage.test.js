import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  areaFromCwe,
  cweLabel,
  issueDescriptionAdf,
  normalizeCweId,
  triageFinding,
} from '../src/triage.js';

const count = (arr, value) => arr.filter((x) => x === value).length;

describe('normalizeCweId', () => {
  it('accepts a number, numeric string, and prefixed string', () => {
    assert.equal(normalizeCweId(89), 89);
    assert.equal(normalizeCweId('89'), 89);
    assert.equal(normalizeCweId('CWE-89'), 89);
    assert.equal(normalizeCweId('cwe-89'), 89);
    assert.equal(normalizeCweId(' CWE-89 '), 89);
  });

  it('returns null for missing or unparseable input', () => {
    assert.equal(normalizeCweId(null), null);
    assert.equal(normalizeCweId(undefined), null);
    assert.equal(normalizeCweId(''), null);
    assert.equal(normalizeCweId('CWE-'), null);
    assert.equal(normalizeCweId('abc'), null);
  });
});

describe('areaFromCwe / cweLabel with prefixed input', () => {
  it('maps CWE-89 to backend and CWE-89 (no doubling)', () => {
    assert.equal(areaFromCwe('CWE-89'), 'backend');
    assert.equal(cweLabel('CWE-89'), 'CWE-89');
    assert.equal(areaFromCwe(89), 'backend');
    assert.equal(cweLabel(89), 'CWE-89');
  });

  it('falls back to security / null for unknown or missing input', () => {
    assert.equal(areaFromCwe(null), 'security');
    assert.equal(areaFromCwe('abc'), 'security');
    assert.equal(cweLabel(null), null);
  });
});

describe('triageFinding labels', () => {
  it("cwe 'CWE-89' gives area backend and 'cwe-89' exactly once", () => {
    const t = triageFinding({ title: 'SQL injection in login form', cvss: 9.8, cwe: 'CWE-89' });
    assert.equal(t.area, 'backend');
    assert.equal(count(t.labels, 'cwe-89'), 1);
    assert.equal(count(t.labels, 'security'), 1);
    assert.deepEqual(t.labels, ['security', 'critical', 'backend', 'cwe-89']);
  });

  it("cwe 89 and '89' give the same result as 'CWE-89'", () => {
    const a = triageFinding({ title: 'x', cvss: 9.8, cwe: 89 });
    const b = triageFinding({ title: 'x', cvss: 9.8, cwe: '89' });
    const c = triageFinding({ title: 'x', cvss: 9.8, cwe: 'CWE-89' });
    assert.deepEqual(a.labels, c.labels);
    assert.deepEqual(b.labels, c.labels);
    assert.equal(a.area, 'backend');
    assert.equal(b.area, 'backend');
  });

  it('no CWE still gives area security with security exactly once', () => {
    const t = triageFinding({ title: 'x', cvss: 5.0 });
    assert.equal(t.area, 'security');
    assert.equal(count(t.labels, 'security'), 1);
    assert.deepEqual(t.labels, ['security', 'medium']);
  });
});

describe('issueDescriptionAdf', () => {
  it("stores CWE as 'CWE-89', never 'CWE-CWE-89'", () => {
    const finding = { title: 'SQL injection in login form', cvss: 9.8, cwe: 'CWE-89' };
    const adf = issueDescriptionAdf(finding, triageFinding(finding));
    const text = JSON.stringify(adf);
    assert.ok(text.includes('CWE-89'));
    assert.ok(!text.includes('CWE-CWE-89'));
  });
});

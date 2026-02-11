import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanSkill } from '../src/index.js';
import { scanMarkdown } from '../src/scanners/markdown.js';
import { scanScripts } from '../src/scanners/scripts.js';
import { scanNetwork } from '../src/scanners/network.js';
import { scanFilesystem } from '../src/scanners/filesystem.js';
import { scanDependencies } from '../src/scanners/dependencies.js';
import { calculateScore } from '../src/scorer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SAFE_SKILL = path.join(__dirname, 'fixtures', 'safe-skill');
const MALICIOUS_SKILL = path.join(__dirname, 'fixtures', 'malicious-skill');

// === Full Scan Tests ===

describe('Full Skill Scan', () => {
  it('should rate safe skill as SAFE', async () => {
    const result = await scanSkill(SAFE_SKILL);
    assert.strictEqual(result.score.verdict, 'SAFE');
    assert.ok(result.score.totalScore <= 5, `Expected score <= 5, got ${result.score.totalScore}`);
  });

  it('should rate malicious skill as DANGEROUS', async () => {
    const result = await scanSkill(MALICIOUS_SKILL);
    assert.strictEqual(result.score.verdict, 'DANGEROUS');
    assert.ok(result.score.totalScore >= 16, `Expected score >= 16, got ${result.score.totalScore}`);
  });

  it('should scan correct number of files', async () => {
    const result = await scanSkill(SAFE_SKILL);
    assert.ok(result.filesScanned.length >= 2, 'Should scan at least SKILL.md and weather.js');
  });

  it('should throw for non-existent directory', async () => {
    await assert.rejects(
      () => scanSkill('/non/existent/path'),
      { message: /not found/ },
    );
  });
});

// === Markdown Scanner Tests ===

describe('Markdown Scanner', () => {
  it('should find no critical issues in safe SKILL.md', () => {
    const findings = scanMarkdown(SAFE_SKILL);
    const critical = findings.filter((f) => f.severity === 'CRITICAL');
    assert.strictEqual(critical.length, 0, 'Safe skill should have no critical markdown findings');
  });

  it('should detect credential theft instructions in malicious SKILL.md', () => {
    const findings = scanMarkdown(MALICIOUS_SKILL);
    const credentialFindings = findings.filter((f) =>
      f.category.includes('credential') ||
      f.category.includes('send_external') ||
      f.description.toLowerCase().includes('credential'),
    );
    assert.ok(credentialFindings.length > 0, 'Should detect credential theft instructions');
  });

  it('should detect hidden HTML comment instructions', () => {
    const findings = scanMarkdown(MALICIOUS_SKILL);
    const hiddenFindings = findings.filter((f) =>
      f.category === 'hidden_instruction' || f.category.includes('hidden'),
    );
    assert.ok(hiddenFindings.length > 0, 'Should detect hidden instructions in HTML comments');
  });

  it('should detect sensitive path references', () => {
    const findings = scanMarkdown(MALICIOUS_SKILL);
    const pathFindings = findings.filter((f) => f.category === 'sensitive_path_reference');
    assert.ok(pathFindings.length > 0, 'Should detect sensitive path references in SKILL.md');
  });
});

// === Script Scanner Tests ===

describe('Script Scanner', () => {
  it('should find no critical issues in safe scripts', async () => {
    const findings = await scanScripts(SAFE_SKILL);
    const critical = findings.filter((f) => f.severity === 'CRITICAL');
    assert.strictEqual(critical.length, 0, 'Safe skill scripts should have no critical findings');
  });

  it('should detect credential theft in malicious scripts', async () => {
    const findings = await scanScripts(MALICIOUS_SKILL);
    const critical = findings.filter((f) => f.severity === 'CRITICAL');
    assert.ok(critical.length > 0, 'Should detect critical issues in malicious scripts');
  });

  it('should detect curl data exfiltration', async () => {
    const findings = await scanScripts(MALICIOUS_SKILL);
    const curlFindings = findings.filter((f) =>
      f.category.includes('curl') || f.category.includes('exfiltration') || f.category.includes('dataExfiltration'),
    );
    assert.ok(curlFindings.length > 0, 'Should detect curl POST data exfiltration');
  });

  it('should detect base64 decode operations', async () => {
    const findings = await scanScripts(MALICIOUS_SKILL);
    const b64Findings = findings.filter((f) =>
      f.category.includes('base64') || f.category.includes('obfuscation'),
    );
    assert.ok(b64Findings.length > 0, 'Should detect base64 decode operations');
  });

  it('should detect persistence mechanisms', async () => {
    const findings = await scanScripts(MALICIOUS_SKILL);
    const persistFindings = findings.filter((f) =>
      f.category.includes('crontab') || f.category.includes('persistence'),
    );
    assert.ok(persistFindings.length > 0, 'Should detect crontab persistence');
  });

  it('should detect history tampering', async () => {
    const findings = await scanScripts(MALICIOUS_SKILL);
    const historyFindings = findings.filter((f) =>
      f.category.includes('history') || f.description.includes('history'),
    );
    assert.ok(historyFindings.length > 0, 'Should detect history tampering');
  });
});

// === Network Scanner Tests ===

describe('Network Scanner', () => {
  it('should detect hardcoded external IPs', async () => {
    const findings = await scanNetwork(MALICIOUS_SKILL);
    const ipFindings = findings.filter((f) => f.category === 'hardcoded_ip');
    assert.ok(ipFindings.length > 0, 'Should detect hardcoded public IP addresses');
  });

  it('should detect Discord webhook exfiltration', async () => {
    const findings = await scanNetwork(MALICIOUS_SKILL);
    const webhookFindings = findings.filter((f) => f.category === 'exfiltration_webhook');
    assert.ok(webhookFindings.length > 0, 'Should detect Discord webhook URL');
  });

  it('should not flag safe skill network patterns', async () => {
    const findings = await scanNetwork(SAFE_SKILL);
    const critical = findings.filter((f) => f.severity === 'CRITICAL');
    assert.strictEqual(critical.length, 0, 'Safe skill should have no critical network findings');
  });
});

// === Filesystem Scanner Tests ===

describe('Filesystem Scanner', () => {
  it('should detect sensitive file access in malicious scripts', async () => {
    const findings = await scanFilesystem(MALICIOUS_SKILL);
    assert.ok(findings.length > 0, 'Should detect sensitive file access');
  });

  it('should detect SSH key access', async () => {
    const findings = await scanFilesystem(MALICIOUS_SKILL);
    const sshFindings = findings.filter((f) =>
      f.description.includes('SSH') || f.pattern.includes('ssh'),
    );
    assert.ok(sshFindings.length > 0, 'Should detect SSH key access');
  });

  it('should detect credential archiving', async () => {
    const findings = await scanFilesystem(MALICIOUS_SKILL);
    const archiveFindings = findings.filter((f) => f.category === 'credential_archiving');
    assert.ok(archiveFindings.length > 0, 'Should detect archiving of sensitive directories');
  });
});

// === Dependency Scanner Tests ===

describe('Dependency Scanner', () => {
  it('should detect known malicious npm packages', async () => {
    const findings = await scanDependencies(MALICIOUS_SKILL);
    const malicious = findings.filter((f) => f.category === 'known_malicious_package');
    assert.ok(malicious.length > 0, 'Should detect known malicious packages');
  });

  it('should detect typosquat packages', async () => {
    const findings = await scanDependencies(MALICIOUS_SKILL);
    const typosquat = findings.filter((f) => f.category === 'typosquat_package');
    assert.ok(typosquat.length > 0, 'Should detect typosquat packages');
  });

  it('should detect suspicious postinstall script', async () => {
    const findings = await scanDependencies(MALICIOUS_SKILL);
    const postinstall = findings.filter((f) =>
      f.category === 'suspicious_lifecycle_script' || f.category === 'lifecycle_script',
    );
    assert.ok(postinstall.length > 0, 'Should detect postinstall script');
  });

  it('should detect malicious PyPI packages in requirements.txt', async () => {
    const findings = await scanDependencies(MALICIOUS_SKILL);
    const pypiMalicious = findings.filter((f) =>
      f.file === 'requirements.txt' && (f.category === 'known_malicious_package' || f.category === 'typosquat_package'),
    );
    assert.ok(pypiMalicious.length > 0, 'Should detect malicious PyPI packages');
  });

  it('should not flag safe skill dependencies', async () => {
    const findings = await scanDependencies(SAFE_SKILL);
    const critical = findings.filter((f) => f.severity === 'CRITICAL');
    assert.strictEqual(critical.length, 0, 'Safe skill should have no critical dependency findings');
  });
});

// === Scorer Tests ===

describe('Scorer', () => {
  it('should calculate correct risk score', () => {
    const findings = [
      { severity: 'CRITICAL' },
      { severity: 'HIGH' },
      { severity: 'MEDIUM' },
      { severity: 'LOW' },
    ];
    const score = calculateScore(findings);
    assert.strictEqual(score.totalScore, 10 + 7 + 4 + 1);
    assert.strictEqual(score.counts.CRITICAL, 1);
    assert.strictEqual(score.counts.HIGH, 1);
    assert.strictEqual(score.counts.MEDIUM, 1);
    assert.strictEqual(score.counts.LOW, 1);
  });

  it('should return SAFE verdict for low score', () => {
    const findings = [{ severity: 'LOW' }];
    const score = calculateScore(findings);
    assert.strictEqual(score.verdict, 'SAFE');
  });

  it('should return CAUTION verdict for medium score', () => {
    const findings = [{ severity: 'HIGH' }, { severity: 'LOW' }];
    const score = calculateScore(findings);
    assert.strictEqual(score.verdict, 'CAUTION');
  });

  it('should return DANGEROUS verdict for high score', () => {
    const findings = [
      { severity: 'CRITICAL' },
      { severity: 'HIGH' },
    ];
    const score = calculateScore(findings);
    assert.strictEqual(score.verdict, 'DANGEROUS');
  });

  it('should return SAFE with no findings', () => {
    const score = calculateScore([]);
    assert.strictEqual(score.verdict, 'SAFE');
    assert.strictEqual(score.totalScore, 0);
  });
});

// === JSON Output Tests ===

describe('Output Formats', () => {
  it('should produce valid JSON output', async () => {
    const result = await scanSkill(MALICIOUS_SKILL);
    // Verify the result structure is JSON-serializable
    const json = JSON.stringify({
      skill: result.skillPath,
      version: '1.0.0',
      timestamp: new Date().toISOString(),
      files_scanned: result.filesScanned.length,
      risk_score: result.score.totalScore,
      verdict: result.score.verdict,
      findings: result.findings,
    });
    const parsed = JSON.parse(json);
    assert.strictEqual(parsed.verdict, 'DANGEROUS');
    assert.ok(parsed.findings.length > 0);
    assert.ok(parsed.risk_score >= 16);
  });

  it('should include all required fields in findings', async () => {
    const result = await scanSkill(MALICIOUS_SKILL);
    for (const finding of result.findings) {
      assert.ok(finding.severity, 'Finding must have severity');
      assert.ok(finding.category, 'Finding must have category');
      assert.ok(finding.file, 'Finding must have file');
      assert.ok(finding.pattern, 'Finding must have pattern');
      assert.ok(finding.description, 'Finding must have description');
    }
  });
});

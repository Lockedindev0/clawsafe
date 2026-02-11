import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { glob } from 'glob';
import { scanMarkdown } from './scanners/markdown.js';
import { scanScripts } from './scanners/scripts.js';
import { scanNetwork } from './scanners/network.js';
import { scanFilesystem } from './scanners/filesystem.js';
import { scanDependencies } from './scanners/dependencies.js';
import { calculateScore } from './scorer.js';
import { reportTable, reportJson } from './reporter.js';

/**
 * Scan a single skill directory.
 * Returns the structured scan result.
 */
export async function scanSkill(skillDir, options = {}) {
  const resolvedDir = path.resolve(skillDir);

  if (!fs.existsSync(resolvedDir)) {
    throw new Error(`Skill directory not found: ${resolvedDir}`);
  }

  if (!fs.statSync(resolvedDir).isDirectory()) {
    throw new Error(`Not a directory: ${resolvedDir}`);
  }

  // Collect all files in the skill
  const allFiles = await glob('**/*', {
    cwd: resolvedDir,
    nodir: true,
    ignore: ['node_modules/**'],
  });

  // Run all scanners in parallel
  const [markdownFindings, scriptFindings, networkFindings, fsFindings, depFindings] = await Promise.all([
    scanMarkdown(resolvedDir),
    scanScripts(resolvedDir),
    scanNetwork(resolvedDir),
    scanFilesystem(resolvedDir),
    scanDependencies(resolvedDir),
  ]);

  // Merge and deduplicate findings
  const allFindings = deduplicateFindings([
    ...markdownFindings,
    ...scriptFindings,
    ...networkFindings,
    ...fsFindings,
    ...depFindings,
  ]);

  // Calculate score
  const score = calculateScore(allFindings);

  return {
    skillPath: skillDir,
    filesScanned: allFiles,
    findings: allFindings,
    score,
  };
}

/**
 * Scan all skills in the default OpenClaw workspace directory.
 */
export async function scanAll(options = {}) {
  const homeDir = os.homedir();
  const skillsDir = path.join(homeDir, '.openclaw', 'workspace', 'skills');

  if (!fs.existsSync(skillsDir)) {
    throw new Error(
      `OpenClaw skills directory not found: ${skillsDir}\n` +
      'Make sure OpenClaw is installed and you have skills in ~/.openclaw/workspace/skills/',
    );
  }

  const entries = fs.readdirSync(skillsDir, { withFileTypes: true });
  const skillDirs = entries
    .filter((e) => e.isDirectory())
    .map((e) => path.join(skillsDir, e.name));

  if (skillDirs.length === 0) {
    throw new Error(`No skills found in ${skillsDir}`);
  }

  const results = [];
  for (const dir of skillDirs) {
    const result = await scanSkill(dir, options);
    results.push(result);
  }

  return results;
}

/**
 * Clone and scan a skill from a GitHub URL.
 */
export async function scanUrl(url, options = {}) {
  const { execSync } = await import('node:child_process');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clawsafe-'));

  try {
    // Clone the repo
    execSync(`git clone --depth 1 "${url}" "${tmpDir}"`, {
      stdio: 'pipe',
      timeout: 30000,
    });

    const result = await scanSkill(tmpDir, options);
    result.skillPath = url;
    return result;
  } finally {
    // Clean up temp directory
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Output the result in the specified format.
 */
export function outputResult(result, format = 'table', options = {}) {
  if (format === 'json') {
    reportJson(result);
  } else {
    reportTable(result, options);
  }
}

/**
 * Remove duplicate findings (same file, line, category).
 */
function deduplicateFindings(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const key = `${f.file}:${f.line}:${f.category}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

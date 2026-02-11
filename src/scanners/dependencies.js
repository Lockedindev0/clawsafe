import fs from 'node:fs';
import path from 'node:path';
import { maliciousNpmPackages, maliciousPypiPackages } from '../rules/patterns.js';

// Common legitimate packages for typosquat comparison
const POPULAR_NPM_PACKAGES = [
  'express', 'react', 'lodash', 'axios', 'chalk', 'commander', 'webpack',
  'typescript', 'eslint', 'prettier', 'jest', 'mocha', 'mongoose', 'mysql',
  'redis', 'socket.io', 'passport', 'cors', 'dotenv', 'bcrypt', 'jsonwebtoken',
  'moment', 'dayjs', 'underscore', 'async', 'request', 'requests', 'node-fetch',
  'cross-env', 'nodemon', 'pm2', 'grunt-cli', 'gulp-cli',
];

const POPULAR_PYPI_PACKAGES = [
  'requests', 'flask', 'django', 'numpy', 'pandas', 'tensorflow', 'torch',
  'beautifulsoup4', 'selenium', 'scrapy', 'pillow', 'opencv-python', 'scipy',
  'matplotlib', 'scikit-learn', 'sqlalchemy', 'celery', 'redis', 'boto3',
  'pyautogui', 'discord.py', 'python-nmap', 'python-dateutil', 'torchvision',
];

/**
 * Calculate Levenshtein distance for typosquat detection
 */
function levenshtein(a, b) {
  const matrix = [];
  for (let i = 0; i <= b.length; i++) matrix[i] = [i];
  for (let j = 0; j <= a.length; j++) matrix[0][j] = j;
  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      const cost = a[j - 1] === b[i - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost,
      );
    }
  }
  return matrix[b.length][a.length];
}

/**
 * Check if a package name looks like a typosquat of a popular package
 */
function findTyposquatTarget(pkgName, popularPackages) {
  for (const popular of popularPackages) {
    if (pkgName === popular) continue;
    const distance = levenshtein(pkgName.toLowerCase(), popular.toLowerCase());
    // Flag if within edit distance of 2 (likely typo/squat)
    if (distance > 0 && distance <= 2 && pkgName.length >= 3) {
      return popular;
    }
  }
  return null;
}

/**
 * Analyzes dependencies from package.json and requirements.txt for threats.
 */
export async function scanDependencies(skillDir) {
  const findings = [];

  // === Check package.json ===
  const pkgJsonPath = path.join(skillDir, 'package.json');
  if (fs.existsSync(pkgJsonPath)) {
    let pkgJson;
    try {
      pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf-8'));
    } catch {
      findings.push({
        severity: 'LOW',
        category: 'invalid_package_json',
        file: 'package.json',
        line: 1,
        pattern: 'Invalid package.json',
        code_snippet: '',
        description: 'package.json could not be parsed — may be corrupted or intentionally malformed',
      });
      return findings;
    }

    const allDeps = {
      ...pkgJson.dependencies,
      ...pkgJson.devDependencies,
    };

    for (const [name, version] of Object.entries(allDeps || {})) {
      // Check against known malicious packages
      if (maliciousNpmPackages.includes(name.toLowerCase())) {
        findings.push({
          severity: 'CRITICAL',
          category: 'known_malicious_package',
          file: 'package.json',
          line: 1,
          pattern: `Known malicious npm package: ${name}`,
          code_snippet: `"${name}": "${version}"`,
          description: `Package "${name}" is a known malicious npm package`,
        });
      }

      // Typosquat detection
      const target = findTyposquatTarget(name, POPULAR_NPM_PACKAGES);
      if (target) {
        findings.push({
          severity: 'HIGH',
          category: 'typosquat_package',
          file: 'package.json',
          line: 1,
          pattern: `Possible typosquat of "${target}"`,
          code_snippet: `"${name}": "${version}"`,
          description: `Package "${name}" looks like a typosquat of popular package "${target}"`,
        });
      }

      // Check for git/URL dependencies (can point to malicious repos)
      if (typeof version === 'string' && (version.startsWith('git') || version.startsWith('http') || version.includes('github'))) {
        findings.push({
          severity: 'MEDIUM',
          category: 'url_dependency',
          file: 'package.json',
          line: 1,
          pattern: 'Dependency installed from URL/git',
          code_snippet: `"${name}": "${version}"`,
          description: `Package "${name}" is installed from a URL/git repo — cannot verify against npm registry`,
        });
      }
    }

    // Check for suspicious scripts
    const scripts = pkgJson.scripts || {};
    for (const [scriptName, scriptCmd] of Object.entries(scripts)) {
      if (['preinstall', 'postinstall', 'preuninstall', 'postuninstall'].includes(scriptName)) {
        const suspicious = /(?:curl|wget|bash|sh|python|node\s+-e|eval|exec|nc\b|ncat|netcat)/i;
        if (suspicious.test(scriptCmd)) {
          findings.push({
            severity: 'HIGH',
            category: 'suspicious_lifecycle_script',
            file: 'package.json',
            line: 1,
            pattern: `Suspicious ${scriptName} script`,
            code_snippet: `"${scriptName}": "${scriptCmd.substring(0, 150)}"`,
            description: `Lifecycle script "${scriptName}" contains suspicious commands — may execute malicious code on install`,
          });
        } else {
          findings.push({
            severity: 'LOW',
            category: 'lifecycle_script',
            file: 'package.json',
            line: 1,
            pattern: `Has ${scriptName} script`,
            code_snippet: `"${scriptName}": "${scriptCmd.substring(0, 150)}"`,
            description: `Package has a "${scriptName}" lifecycle script — review before installing`,
          });
        }
      }
    }
  }

  // === Check requirements.txt ===
  const reqTxtPath = path.join(skillDir, 'requirements.txt');
  if (fs.existsSync(reqTxtPath)) {
    const content = fs.readFileSync(reqTxtPath, 'utf-8');
    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('#')) continue;

      // Extract package name (remove version specifiers)
      const pkgName = line.split(/[>=<!\[;@\s]/)[0].trim();
      if (!pkgName) continue;

      // Check against known malicious packages
      if (maliciousPypiPackages.includes(pkgName.toLowerCase())) {
        findings.push({
          severity: 'CRITICAL',
          category: 'known_malicious_package',
          file: 'requirements.txt',
          line: i + 1,
          pattern: `Known malicious PyPI package: ${pkgName}`,
          code_snippet: line,
          description: `Package "${pkgName}" is a known malicious PyPI package`,
        });
      }

      // Typosquat detection
      const target = findTyposquatTarget(pkgName, POPULAR_PYPI_PACKAGES);
      if (target) {
        findings.push({
          severity: 'HIGH',
          category: 'typosquat_package',
          file: 'requirements.txt',
          line: i + 1,
          pattern: `Possible typosquat of "${target}"`,
          code_snippet: line,
          description: `Package "${pkgName}" looks like a typosquat of popular package "${target}"`,
        });
      }

      // Check for URL-based installs
      if (line.includes('://') || line.startsWith('git+')) {
        findings.push({
          severity: 'MEDIUM',
          category: 'url_dependency',
          file: 'requirements.txt',
          line: i + 1,
          pattern: 'Dependency installed from URL/git',
          code_snippet: line,
          description: `Package installed from URL — cannot verify against PyPI registry`,
        });
      }
    }
  }

  return findings;
}

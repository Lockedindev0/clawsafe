import chalk from 'chalk';
import { SEVERITY_SCORES } from './scorer.js';

const VERSION = '1.0.0';

const SEVERITY_COLORS = {
  CRITICAL: chalk.red.bold,
  HIGH: chalk.red,
  MEDIUM: chalk.yellow,
  LOW: chalk.gray,
};

const SEVERITY_ICONS = {
  CRITICAL: '\u274C',
  HIGH: '\u26A0\uFE0F ',
  MEDIUM: '\u26A0\uFE0F ',
  LOW: '\u2139\uFE0F ',
};

/**
 * Print the scan report in table format to terminal.
 */
export function reportTable(result, { verbose = false } = {}) {
  const { skillPath, filesScanned, findings, score } = result;

  console.log('');
  console.log(chalk.cyan.bold(`\uD83E\uDD80 ClawSafe v${VERSION} \u2014 OpenClaw Skill Security Scanner`));
  console.log('');
  console.log(`Scanning: ${chalk.white.bold(skillPath)}`);
  console.log('');
  console.log(`\uD83D\uDCC1 Files scanned: ${chalk.white.bold(filesScanned.length)}`);
  console.log(`   ${filesScanned.join(', ')}`);
  console.log('');

  if (findings.length === 0) {
    console.log(chalk.green.bold('\u2705 No security issues found!'));
    console.log('');
    console.log(chalk.dim('Note: Static analysis cannot catch everything. Always review skills before installing.'));
    console.log('');
    return;
  }

  // Sort findings by severity
  const sortedFindings = [...findings].sort((a, b) => {
    const scoreA = SEVERITY_SCORES[a.severity] || 0;
    const scoreB = SEVERITY_SCORES[b.severity] || 0;
    return scoreB - scoreA;
  });

  console.log(chalk.bold('\uD83D\uDD0D Findings:'));
  console.log('');

  for (const finding of sortedFindings) {
    const color = SEVERITY_COLORS[finding.severity] || chalk.white;
    const icon = SEVERITY_ICONS[finding.severity] || '';

    console.log(`  ${icon} ${color(finding.severity + ':')} ${chalk.white.bold(finding.pattern)}`);
    console.log(`     File: ${chalk.cyan(finding.file)}${finding.line ? ` (line ${finding.line})` : ''}`);
    if (verbose && finding.description !== finding.pattern) {
      console.log(`     Detail: ${finding.description}`);
    }
    if (finding.code_snippet) {
      console.log(`     Code: ${chalk.dim(finding.code_snippet)}`);
    }
    console.log('');
  }

  // Score summary
  console.log(chalk.bold(`\uD83D\uDCCA Risk Score: ${score.totalScore}`));
  console.log('');

  const verdictColor = score.verdict === 'SAFE' ? chalk.green.bold
    : score.verdict === 'CAUTION' ? chalk.yellow.bold
      : chalk.red.bold;

  console.log(`   ${score.verdictEmoji} ${verdictColor(`VERDICT: ${score.verdict}`)} \u2014 ${score.verdictDescription}`);
  console.log('');
  console.log(`   Found ${chalk.red.bold(score.counts.CRITICAL)} critical, ${chalk.red(score.counts.HIGH)} high, ${chalk.yellow(score.counts.MEDIUM)} medium, ${chalk.gray(score.counts.LOW)} low issue(s)`);
  console.log('');
  console.log(chalk.dim('Note: Static analysis cannot catch everything. Always review skills manually before installing.'));
  console.log('');
}

/**
 * Return the scan result as a JSON string.
 */
export function reportJson(result) {
  const { skillPath, filesScanned, findings, score } = result;

  const output = {
    skill: skillPath,
    version: VERSION,
    timestamp: new Date().toISOString(),
    files_scanned: filesScanned.length,
    risk_score: score.totalScore,
    verdict: score.verdict,
    findings: findings.map((f) => ({
      severity: f.severity,
      category: f.category,
      file: f.file,
      line: f.line,
      pattern: f.pattern,
      code_snippet: f.code_snippet,
      description: f.description,
    })),
  };

  console.log(JSON.stringify(output, null, 2));
}

const SEVERITY_SCORES = {
  CRITICAL: 10,
  HIGH: 7,
  MEDIUM: 4,
  LOW: 1,
};

const VERDICTS = {
  SAFE: { label: 'SAFE', threshold: 5, emoji: '\u2705', description: 'No significant threats found' },
  CAUTION: { label: 'CAUTION', threshold: 15, emoji: '\u26A0\uFE0F', description: 'Some suspicious patterns, review recommended' },
  DANGEROUS: { label: 'DANGEROUS', threshold: Infinity, emoji: '\u274C', description: 'High-risk skill, do not install' },
};

/**
 * Calculates the overall risk score and verdict from findings.
 */
export function calculateScore(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let totalScore = 0;

  for (const finding of findings) {
    const severity = finding.severity.toUpperCase();
    const score = SEVERITY_SCORES[severity] || 0;
    totalScore += score;
    counts[severity] = (counts[severity] || 0) + 1;
  }

  let verdict;
  if (totalScore <= VERDICTS.SAFE.threshold) {
    verdict = VERDICTS.SAFE;
  } else if (totalScore <= VERDICTS.CAUTION.threshold) {
    verdict = VERDICTS.CAUTION;
  } else {
    verdict = VERDICTS.DANGEROUS;
  }

  return {
    totalScore,
    counts,
    verdict: verdict.label,
    verdictEmoji: verdict.emoji,
    verdictDescription: verdict.description,
  };
}

export { SEVERITY_SCORES };

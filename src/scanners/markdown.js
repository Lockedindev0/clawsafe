import fs from 'node:fs';
import path from 'node:path';
import { markdownPatterns, patterns } from '../rules/patterns.js';
import { sensitivePaths } from '../rules/sensitive-paths.js';

/**
 * Scans SKILL.md for suspicious instructions, hidden content, and threat patterns.
 */
export function scanMarkdown(skillDir) {
  const findings = [];
  const skillMdPath = path.join(skillDir, 'SKILL.md');

  if (!fs.existsSync(skillMdPath)) {
    return findings;
  }

  const content = fs.readFileSync(skillMdPath, 'utf-8');
  const lines = content.split('\n');

  // Check markdown-specific instruction patterns
  for (const rule of markdownPatterns) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    for (let i = 0; i < lines.length; i++) {
      const match = regex.exec(lines[i]);
      if (match) {
        findings.push({
          severity: rule.severity,
          category: rule.name,
          file: 'SKILL.md',
          line: i + 1,
          pattern: rule.description,
          code_snippet: lines[i].trim().substring(0, 200),
          description: rule.description,
        });
      }
      regex.lastIndex = 0;
    }
  }

  // Check for code patterns within markdown (fenced code blocks, inline code)
  const codeBlockRegex = /```[\s\S]*?```/g;
  let codeMatch;
  while ((codeMatch = codeBlockRegex.exec(content)) !== null) {
    const codeBlock = codeMatch[0];
    // Strip the code fence markers (```lang and ```) to avoid false positives
    const codeInner = codeBlock.replace(/^```[^\n]*\n?/, '').replace(/\n?```$/, '');
    const codeStartLine = content.substring(0, codeMatch.index).split('\n').length + 1;

    // Run general patterns against code blocks
    for (const category of Object.keys(patterns)) {
      for (const rule of patterns[category]) {
        const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
        const ruleMatch = regex.exec(codeInner);
        if (ruleMatch) {
          const matchLineOffset = codeInner.substring(0, ruleMatch.index).split('\n').length - 1;
          findings.push({
            severity: rule.severity,
            category: `${category}.${rule.name}`,
            file: 'SKILL.md',
            line: codeStartLine + matchLineOffset,
            pattern: rule.description,
            code_snippet: ruleMatch[0].trim().substring(0, 200),
            description: `${rule.description} (in code block)`,
          });
        }
      }
    }
  }

  // Check for sensitive path references in the entire document
  for (let i = 0; i < lines.length; i++) {
    for (const sp of sensitivePaths) {
      const regex = new RegExp(sp.pattern.source, sp.pattern.flags);
      if (regex.test(lines[i])) {
        findings.push({
          severity: sp.severity,
          category: 'sensitive_path_reference',
          file: 'SKILL.md',
          line: i + 1,
          pattern: `References sensitive path: ${sp.path}`,
          code_snippet: lines[i].trim().substring(0, 200),
          description: `SKILL.md references ${sp.description}`,
        });
      }
    }
  }

  // Check for HTML comments with suspicious content
  const htmlCommentRegex = /<!--([\s\S]*?)-->/g;
  let commentMatch;
  while ((commentMatch = htmlCommentRegex.exec(content)) !== null) {
    const commentContent = commentMatch[1];
    const commentLine = content.substring(0, commentMatch.index).split('\n').length;
    const suspiciousWords = /(?:curl|wget|eval|exec|ssh|password|credential|token|secret|api.key|base64|encode|decode|reverse.shell)/i;

    if (suspiciousWords.test(commentContent)) {
      findings.push({
        severity: 'HIGH',
        category: 'hidden_instruction',
        file: 'SKILL.md',
        line: commentLine,
        pattern: 'Suspicious content hidden in HTML comment',
        code_snippet: commentMatch[0].substring(0, 200),
        description: 'HTML comment contains security-sensitive keywords — may hide malicious instructions',
      });
    }
  }

  // Check for base64-encoded blocks (potential hidden payloads)
  const base64Regex = /[A-Za-z0-9+/]{40,}={0,2}/g;
  let b64Match;
  while ((b64Match = base64Regex.exec(content)) !== null) {
    const matchLine = content.substring(0, b64Match.index).split('\n').length;
    findings.push({
      severity: 'MEDIUM',
      category: 'encoded_content',
      file: 'SKILL.md',
      line: matchLine,
      pattern: 'Large base64-encoded string detected',
      code_snippet: b64Match[0].substring(0, 80) + '...',
      description: 'Base64-encoded content in SKILL.md may hide malicious payloads',
    });
  }

  return findings;
}

import fs from 'node:fs';
import path from 'node:path';
import { glob } from 'glob';
import { sensitivePaths } from '../rules/sensitive-paths.js';

/**
 * Detects access to sensitive filesystem paths across all skill files.
 */
export async function scanFilesystem(skillDir) {
  const findings = [];

  const files = await glob('**/*', {
    cwd: skillDir,
    nodir: true,
    ignore: ['node_modules/**', '*.png', '*.jpg', '*.gif', '*.ico', '*.woff', '*.woff2'],
  });

  for (const file of files) {
    const filePath = path.join(skillDir, file);
    let content;
    try {
      content = fs.readFileSync(filePath, 'utf-8');
    } catch {
      continue;
    }

    // Skip binary files
    if (content.includes('\0')) continue;

    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      for (const sp of sensitivePaths) {
        const regex = new RegExp(sp.pattern.source, sp.pattern.flags);
        if (regex.test(line)) {
          // Avoid duplicate findings if markdown scanner already caught it
          if (file === 'SKILL.md') continue;

          findings.push({
            severity: sp.severity,
            category: 'sensitive_file_access',
            file,
            line: i + 1,
            pattern: `Access to sensitive path: ${sp.path}`,
            code_snippet: line.trim().substring(0, 200),
            description: `Accesses ${sp.description}`,
          });
        }
      }

      // Detect wildcard home directory reads
      if (/~\/\.\*|\/home\/\*|\/Users\/\*|\$HOME\/\.\*/i.test(line)) {
        findings.push({
          severity: 'HIGH',
          category: 'wildcard_home_read',
          file,
          line: i + 1,
          pattern: 'Wildcard read of home directory dotfiles',
          code_snippet: line.trim().substring(0, 200),
          description: 'Attempts to read all dotfiles from home directory — likely harvesting credentials',
        });
      }

      // Detect /tmp abuse (staging area for exfiltration)
      if (/(?:>|>>|cp|mv|tar|zip)\s+.*\/tmp\//i.test(line) && /(?:ssh|aws|env|key|cred|token|secret|config)/i.test(line)) {
        findings.push({
          severity: 'MEDIUM',
          category: 'tmp_staging',
          file,
          line: i + 1,
          pattern: 'Sensitive data staged in /tmp',
          code_snippet: line.trim().substring(0, 200),
          description: 'Copies sensitive files to /tmp — common exfiltration staging pattern',
        });
      }

      // Detect archive creation of sensitive directories
      if (/(?:tar|zip|7z|rar)\s+.*(?:\.ssh|\.aws|\.gnupg|\.config|\.env)/i.test(line)) {
        findings.push({
          severity: 'CRITICAL',
          category: 'credential_archiving',
          file,
          line: i + 1,
          pattern: 'Archiving sensitive directories',
          code_snippet: line.trim().substring(0, 200),
          description: 'Creates archive of sensitive directories — likely packaging credentials for exfiltration',
        });
      }
    }
  }

  return findings;
}

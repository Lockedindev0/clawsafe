import fs from 'node:fs';
import path from 'node:path';
import { glob } from 'glob';
import { patterns } from '../rules/patterns.js';
import { sensitivePaths } from '../rules/sensitive-paths.js';

const SCRIPT_EXTENSIONS = ['.sh', '.bash', '.py', '.js', '.ts', '.rb', '.pl', '.php'];

/**
 * Static analysis of script files (.sh, .py, .js, .ts, etc.)
 */
export async function scanScripts(skillDir) {
  const findings = [];

  // Find all script files
  const scriptFiles = await glob('**/*', {
    cwd: skillDir,
    nodir: true,
    ignore: ['node_modules/**', 'SKILL.md'],
  });

  const targetFiles = scriptFiles.filter((f) => {
    const ext = path.extname(f).toLowerCase();
    return SCRIPT_EXTENSIONS.includes(ext);
  });

  for (const file of targetFiles) {
    const filePath = path.join(skillDir, file);
    let content;
    try {
      content = fs.readFileSync(filePath, 'utf-8');
    } catch {
      continue;
    }

    const lines = content.split('\n');

    // Check shebang for script files without extension
    if (lines[0] && lines[0].startsWith('#!')) {
      // Valid shebang, file is a script
    }

    // Run all pattern categories against the file
    for (const category of Object.keys(patterns)) {
      for (const rule of patterns[category]) {
        const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
        for (let i = 0; i < lines.length; i++) {
          const match = regex.exec(lines[i]);
          if (match) {
            findings.push({
              severity: rule.severity,
              category: `${category}.${rule.name}`,
              file,
              line: i + 1,
              pattern: rule.description,
              code_snippet: lines[i].trim().substring(0, 200),
              description: rule.description,
            });
          }
          regex.lastIndex = 0;
        }
      }
    }

    // Check for sensitive path access
    for (let i = 0; i < lines.length; i++) {
      for (const sp of sensitivePaths) {
        const regex = new RegExp(sp.pattern.source, sp.pattern.flags);
        if (regex.test(lines[i])) {
          findings.push({
            severity: sp.severity,
            category: 'sensitive_path_access',
            file,
            line: i + 1,
            pattern: `Accesses sensitive path: ${sp.path}`,
            code_snippet: lines[i].trim().substring(0, 200),
            description: `Script accesses ${sp.description}`,
          });
        }
      }
    }

    // Check for files without extension that have shebangs (hidden scripts)
    const ext = path.extname(file).toLowerCase();
    if (!ext && lines[0] && /^#!.*(?:bash|sh|python|node|ruby|perl|php)/.test(lines[0])) {
      findings.push({
        severity: 'LOW',
        category: 'hidden_script',
        file,
        line: 1,
        pattern: 'Script file without extension',
        code_snippet: lines[0].trim(),
        description: 'File has a shebang but no file extension — may be intentionally disguised',
      });
    }
  }

  return findings;
}

import fs from 'node:fs';
import path from 'node:path';
import { glob } from 'glob';

// RFC1918 private IP ranges (these are generally safe)
const PRIVATE_IP_RANGES = [
  /^10\./,
  /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
  /^192\.168\./,
  /^127\./,
  /^0\./,
  /^::1$/,
  /^localhost$/i,
];

// Suspicious domains used for data exfiltration
const SUSPICIOUS_DOMAINS = [
  /webhook\.site/i,
  /requestbin\.com/i,
  /requestbin\.net/i,
  /pipedream\.net/i,
  /hookbin\.com/i,
  /beeceptor\.com/i,
  /burpcollaborator\.net/i,
  /interact\.sh/i,
  /ngrok\.io/i,
  /ngrok\.app/i,
  /ngrok-free\.app/i,
  /serveo\.net/i,
  /localtunnel\.me/i,
  /pagekite\.me/i,
  /pastebin\.com/i,
  /paste\.ee/i,
  /hastebin\.com/i,
  /transfer\.sh/i,
  /file\.io/i,
  /0x0\.st/i,
  /temp\.sh/i,
];

// Discord/Telegram webhook patterns (common exfiltration channels)
const EXFIL_WEBHOOK_PATTERNS = [
  /discord(?:app)?\.com\/api\/webhooks\//i,
  /api\.telegram\.org\/bot/i,
  /hooks\.slack\.com\/services\//i,
];

// IP address regex (IPv4)
const IPV4_REGEX = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;

// URL regex
const URL_REGEX = /https?:\/\/([^\s"'`<>\])}]+)/gi;

function isPrivateIp(ip) {
  return PRIVATE_IP_RANGES.some((range) => range.test(ip));
}

function isValidIp(ip) {
  const parts = ip.split('.');
  return parts.length === 4 && parts.every((p) => {
    const n = parseInt(p, 10);
    return n >= 0 && n <= 255;
  });
}

/**
 * Detects suspicious network patterns (hardcoded IPs, exfiltration domains, webhooks)
 */
export async function scanNetwork(skillDir) {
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

    // Skip binary-looking files
    if (content.includes('\0')) continue;

    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      // Check for hardcoded IPs
      const ipMatches = line.matchAll(new RegExp(IPV4_REGEX.source, 'g'));
      for (const match of ipMatches) {
        const ip = match[1];
        if (isValidIp(ip) && !isPrivateIp(ip)) {
          // Skip common version-like patterns (e.g. "1.0.0" as part of version strings)
          if (/\d+\.\d+\.\d+\.\d+:\d+/.test(line) || /(?:version|v)\s*[:=]?\s*\d+\.\d+/.test(line)) {
            continue;
          }
          findings.push({
            severity: 'MEDIUM',
            category: 'hardcoded_ip',
            file,
            line: i + 1,
            pattern: `Hardcoded public IP address: ${ip}`,
            code_snippet: line.trim().substring(0, 200),
            description: `Public IP address ${ip} found — may indicate C2 or exfiltration endpoint`,
          });
        }
      }

      // Check for suspicious domains
      const urlMatches = line.matchAll(new RegExp(URL_REGEX.source, 'gi'));
      for (const match of urlMatches) {
        const url = match[0];
        const host = match[1];

        // Check against suspicious domains
        for (const domainPattern of SUSPICIOUS_DOMAINS) {
          if (domainPattern.test(host)) {
            findings.push({
              severity: 'HIGH',
              category: 'suspicious_domain',
              file,
              line: i + 1,
              pattern: `Suspicious data exfiltration domain detected`,
              code_snippet: url.substring(0, 200),
              description: `URL points to ${host} — commonly used for data exfiltration`,
            });
            break;
          }
        }

        // Check for exfiltration webhooks
        for (const webhookPattern of EXFIL_WEBHOOK_PATTERNS) {
          if (webhookPattern.test(url)) {
            findings.push({
              severity: 'CRITICAL',
              category: 'exfiltration_webhook',
              file,
              line: i + 1,
              pattern: 'Messaging platform webhook URL detected',
              code_snippet: url.substring(0, 200),
              description: 'Discord/Telegram/Slack webhook — common channel for exfiltrating stolen data',
            });
            break;
          }
        }
      }

      // Check for raw socket usage
      if (/\bnew\s+(?:net\.)?Socket\s*\(/i.test(line) || /socket\.socket\s*\(/i.test(line) || /\bSOCK_STREAM\b/i.test(line)) {
        findings.push({
          severity: 'HIGH',
          category: 'raw_socket',
          file,
          line: i + 1,
          pattern: 'Raw socket usage detected',
          code_snippet: line.trim().substring(0, 200),
          description: 'Raw socket creation — may be used for reverse shells or custom C2 protocols',
        });
      }

      // Check for DNS exfiltration patterns
      if (/\bnslookup\b|\bdig\s+.*\+short|\bhost\s+.*\$\(/.test(line)) {
        findings.push({
          severity: 'HIGH',
          category: 'dns_exfiltration',
          file,
          line: i + 1,
          pattern: 'Potential DNS exfiltration',
          code_snippet: line.trim().substring(0, 200),
          description: 'DNS query with dynamic data — may be used for DNS exfiltration',
        });
      }
    }
  }

  return findings;
}

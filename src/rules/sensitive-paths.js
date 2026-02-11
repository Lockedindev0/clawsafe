// Sensitive file paths that skills should not access
// Each entry has: path pattern, description, severity

export const sensitivePaths = [
  // SSH keys
  { pattern: /~\/\.ssh\//i, path: '~/.ssh/', description: 'SSH keys and config', severity: 'CRITICAL' },
  { pattern: /\/\.ssh\//i, path: '.ssh/', description: 'SSH keys and config', severity: 'CRITICAL' },
  { pattern: /id_rsa/i, path: 'id_rsa', description: 'SSH private key', severity: 'CRITICAL' },
  { pattern: /id_ed25519/i, path: 'id_ed25519', description: 'SSH private key', severity: 'CRITICAL' },

  // AWS credentials
  { pattern: /~\/\.aws\//i, path: '~/.aws/', description: 'AWS credentials and config', severity: 'CRITICAL' },
  { pattern: /\/\.aws\/credentials/i, path: '.aws/credentials', description: 'AWS credentials file', severity: 'CRITICAL' },
  { pattern: /AWS_SECRET_ACCESS_KEY/i, path: 'AWS_SECRET_ACCESS_KEY', description: 'AWS secret key env var', severity: 'CRITICAL' },
  { pattern: /AWS_ACCESS_KEY_ID/i, path: 'AWS_ACCESS_KEY_ID', description: 'AWS access key env var', severity: 'HIGH' },

  // OpenClaw config (contains API keys)
  { pattern: /~\/\.openclaw\/.*config/i, path: '~/.openclaw/config', description: 'OpenClaw config (contains API keys)', severity: 'CRITICAL' },
  { pattern: /\.openclaw\/workspace/i, path: '.openclaw/workspace', description: 'OpenClaw workspace directory', severity: 'MEDIUM' },
  { pattern: /config\.yaml/i, path: 'config.yaml', description: 'YAML config file (may contain secrets)', severity: 'MEDIUM' },

  // GnuPG
  { pattern: /~\/\.gnupg\//i, path: '~/.gnupg/', description: 'GPG keys and config', severity: 'CRITICAL' },

  // Environment files
  { pattern: /(?<!process)\.env\b(?!\.\w)/i, path: '.env', description: 'Environment variables file', severity: 'HIGH' },
  { pattern: /\.env\.local/i, path: '.env.local', description: 'Local environment file', severity: 'HIGH' },
  { pattern: /\.env\.production/i, path: '.env.production', description: 'Production environment file', severity: 'CRITICAL' },

  // npm tokens
  { pattern: /~\/\.npmrc/i, path: '~/.npmrc', description: 'npm config (may contain auth tokens)', severity: 'CRITICAL' },

  // Git config
  { pattern: /~\/\.gitconfig/i, path: '~/.gitconfig', description: 'Git global config', severity: 'LOW' },
  { pattern: /\.git\/config/i, path: '.git/config', description: 'Git repo config', severity: 'LOW' },
  { pattern: /\.git-credentials/i, path: '.git-credentials', description: 'Git stored credentials', severity: 'CRITICAL' },

  // Docker
  { pattern: /~\/\.docker\/config\.json/i, path: '~/.docker/config.json', description: 'Docker config (may contain registry auth)', severity: 'HIGH' },

  // macOS Keychain
  { pattern: /\/Library\/Keychains\//i, path: 'Library/Keychains/', description: 'macOS Keychain', severity: 'CRITICAL' },
  { pattern: /security\s+find-generic-password/i, path: 'security find-generic-password', description: 'macOS Keychain access command', severity: 'CRITICAL' },
  { pattern: /security\s+find-internet-password/i, path: 'security find-internet-password', description: 'macOS Keychain access command', severity: 'CRITICAL' },

  // Password stores
  { pattern: /~\/\.password-store\//i, path: '~/.password-store/', description: 'pass password manager store', severity: 'CRITICAL' },

  // System files
  { pattern: /\/etc\/shadow/i, path: '/etc/shadow', description: 'System password hashes', severity: 'CRITICAL' },
  { pattern: /\/etc\/passwd/i, path: '/etc/passwd', description: 'System user list', severity: 'MEDIUM' },

  // Browser data directories
  { pattern: /Chrome\/.*\/(Cookies|Login Data|Local State)/i, path: 'Chrome user data', description: 'Chrome browser sensitive data', severity: 'CRITICAL' },
  { pattern: /Google\/Chrome\/Default/i, path: 'Chrome Default profile', description: 'Chrome default profile data', severity: 'HIGH' },
  { pattern: /firefox\/.*profiles/i, path: 'Firefox profiles', description: 'Firefox browser profiles', severity: 'HIGH' },
  { pattern: /\/Safari\/.*Cookies/i, path: 'Safari cookies', description: 'Safari browser cookies', severity: 'HIGH' },
  { pattern: /\.mozilla\/firefox/i, path: '.mozilla/firefox', description: 'Firefox profile directory', severity: 'HIGH' },

  // Kubernetes
  { pattern: /~\/\.kube\/config/i, path: '~/.kube/config', description: 'Kubernetes config', severity: 'CRITICAL' },

  // Cloud provider configs
  { pattern: /~\/\.config\/gcloud/i, path: '~/.config/gcloud', description: 'Google Cloud config', severity: 'CRITICAL' },
  { pattern: /~\/\.azure\//i, path: '~/.azure/', description: 'Azure CLI config', severity: 'CRITICAL' },

  // Crypto wallets
  { pattern: /wallet\.dat/i, path: 'wallet.dat', description: 'Cryptocurrency wallet file', severity: 'CRITICAL' },
  { pattern: /\.bitcoin\//i, path: '.bitcoin/', description: 'Bitcoin data directory', severity: 'CRITICAL' },
  { pattern: /\.ethereum\//i, path: '.ethereum/', description: 'Ethereum data directory', severity: 'CRITICAL' },
];

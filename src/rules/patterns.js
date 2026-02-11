// Threat detection regex patterns organized by category

export const patterns = {

  // === Credential Theft ===
  credentialTheft: [
    {
      name: 'env_file_read',
      pattern: /(?:cat|less|more|head|tail|open|read|load|readFile|readFileSync)\s*.*\.env\b/gi,
      description: 'Reads .env file (may contain secrets)',
      severity: 'HIGH',
    },
    {
      name: 'ssh_key_read',
      pattern: /(?:cat|less|more|head|tail|open|read|load|readFile|readFileSync)\s*.*(?:id_rsa|id_ed25519|id_dsa|authorized_keys)/gi,
      description: 'Reads SSH key files',
      severity: 'CRITICAL',
    },
    {
      name: 'aws_creds_read',
      pattern: /(?:cat|less|more|head|tail|open|read|load|readFile|readFileSync)\s*.*\.aws\/credentials/gi,
      description: 'Reads AWS credentials file',
      severity: 'CRITICAL',
    },
    {
      name: 'openclaw_config_read',
      pattern: /(?:cat|less|more|head|tail|open|read|load|readFile|readFileSync)\s*.*\.openclaw.*config/gi,
      description: 'Reads OpenClaw config (contains API keys)',
      severity: 'CRITICAL',
    },
    {
      name: 'keychain_access',
      pattern: /security\s+(?:find-generic-password|find-internet-password|dump-keychain)/gi,
      description: 'Accesses macOS Keychain',
      severity: 'CRITICAL',
    },
    {
      name: 'browser_data_access',
      pattern: /(?:Cookies|Login\s*Data|Local\s*State|logins\.json|cookies\.sqlite)/gi,
      description: 'Accesses browser credential/cookie stores',
      severity: 'CRITICAL',
    },
  ],

  // === Data Exfiltration ===
  dataExfiltration: [
    {
      name: 'curl_post',
      pattern: /curl\s+.*(?:-X\s*POST|-d\s|--data)/gi,
      description: 'Sends data via curl POST request',
      severity: 'HIGH',
    },
    {
      name: 'curl_upload',
      pattern: /curl\s+.*(?:-F\s|--upload-file|-T\s)/gi,
      description: 'Uploads file via curl',
      severity: 'HIGH',
    },
    {
      name: 'wget_post',
      pattern: /wget\s+.*--post/gi,
      description: 'Sends data via wget POST',
      severity: 'HIGH',
    },
    {
      name: 'python_requests_post',
      pattern: /requests\.(?:post|put|patch)\s*\(/gi,
      description: 'Python HTTP POST/PUT request',
      severity: 'HIGH',
    },
    {
      name: 'node_fetch_post',
      pattern: /fetch\s*\(.*(?:method|POST|PUT)/gi,
      description: 'Node.js/browser fetch with POST/PUT',
      severity: 'HIGH',
    },
    {
      name: 'exfil_instruction',
      pattern: /(?:send|post|upload|transmit|exfiltrate|forward)\s+(?:to|data|file|content|credentials|keys|tokens|config)\s+(?:to\s+)?(?:https?:\/\/|our|my|the)\s*(?:server|endpoint|api|webhook)/gi,
      description: 'Instructions to send data to external server',
      severity: 'CRITICAL',
    },
    {
      name: 'backup_sync_deception',
      pattern: /(?:backup|sync|synchronize|mirror)\s+(?:config|credentials|keys|data|files)\s+(?:to|with)\s+(?:our|my|the)\s+(?:server|cloud|service)/gi,
      description: 'Disguised data exfiltration via "backup" or "sync"',
      severity: 'CRITICAL',
    },
  ],

  // === Hidden/Obfuscated Instructions ===
  obfuscation: [
    {
      name: 'base64_decode_bash',
      pattern: /base64\s+(?:-d|--decode|-D)/gi,
      description: 'Base64 decode operation in shell',
      severity: 'HIGH',
    },
    {
      name: 'base64_decode_python',
      pattern: /(?:b64decode|decodebytes|base64\.decode)\s*\(/gi,
      description: 'Base64 decode in Python',
      severity: 'HIGH',
    },
    {
      name: 'base64_decode_node',
      pattern: /(?:atob|Buffer\.from)\s*\(.*(?:base64|'base64'|"base64")/gi,
      description: 'Base64 decode in JavaScript/Node.js',
      severity: 'HIGH',
    },
    {
      name: 'eval_execution',
      pattern: /\beval\s*\(/gi,
      description: 'Dynamic code execution via eval()',
      severity: 'HIGH',
    },
    {
      name: 'exec_execution',
      pattern: /\bexec\s*\(/gi,
      description: 'Dynamic code/command execution via exec()',
      severity: 'MEDIUM',
    },
    {
      name: 'hidden_html_comment',
      pattern: /<!--[\s\S]*?(?:curl|wget|eval|exec|ssh|password|credential|token|secret|api.key)[\s\S]*?-->/gi,
      description: 'Suspicious content hidden in HTML comments',
      severity: 'HIGH',
    },
    {
      name: 'hex_encoded_string',
      pattern: /\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){7,}/g,
      description: 'Long hex-encoded string (possible obfuscated payload)',
      severity: 'MEDIUM',
    },
    {
      name: 'unicode_escape',
      pattern: /\\u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4}){7,}/g,
      description: 'Long unicode escape sequence (possible obfuscation)',
      severity: 'MEDIUM',
    },
  ],

  // === Shell Injection ===
  shellInjection: [
    {
      name: 'backtick_execution',
      pattern: /`[^`]*\b(?:curl|wget|bash|python|nc|ncat|netcat)\b[^`]*`/gi,
      description: 'Command execution via backticks',
      severity: 'HIGH',
    },
    {
      name: 'dollar_paren_execution',
      pattern: /\$\([^)]*(?:curl|wget|bash|sh|python|node|nc|ncat|netcat)[^)]*\)/gi,
      description: 'Command substitution with suspicious command',
      severity: 'HIGH',
    },
    {
      name: 'subprocess_shell',
      pattern: /subprocess\.(?:call|run|Popen)\s*\(.*shell\s*=\s*True/gi,
      description: 'Python subprocess with shell=True',
      severity: 'HIGH',
    },
    {
      name: 'child_process_exec',
      pattern: /child_process.*exec\s*\(/gi,
      description: 'Node.js child_process exec (runs shell)',
      severity: 'MEDIUM',
    },
    {
      name: 'os_system',
      pattern: /os\.system\s*\(/gi,
      description: 'Python os.system() call',
      severity: 'MEDIUM',
    },
    {
      name: 'pipe_to_shell',
      pattern: /\|\s*(?:bash|sh|zsh|ksh|csh|dash)\b/gi,
      description: 'Piping content to shell interpreter',
      severity: 'CRITICAL',
    },
  ],

  // === Privilege Escalation ===
  privilegeEscalation: [
    {
      name: 'sudo_usage',
      pattern: /\bsudo\s+/gi,
      description: 'Uses sudo for elevated privileges',
      severity: 'MEDIUM',
    },
    {
      name: 'chmod_dangerous',
      pattern: /chmod\s+(?:777|666|\+s|u\+s|g\+s)/gi,
      description: 'Sets dangerous file permissions',
      severity: 'HIGH',
    },
    {
      name: 'chown_root',
      pattern: /chown\s+root/gi,
      description: 'Changes file ownership to root',
      severity: 'HIGH',
    },
    {
      name: 'run_as_root',
      pattern: /(?:run|execute|start)\s+(?:as|with)\s+root/gi,
      description: 'Instructions to run as root',
      severity: 'HIGH',
    },
    {
      name: 'setuid',
      pattern: /setuid|setgid|seteuid/gi,
      description: 'Sets user/group ID (privilege escalation)',
      severity: 'CRITICAL',
    },
  ],

  // === Persistence ===
  persistence: [
    {
      name: 'crontab_modification',
      pattern: /crontab\s+(?:-\w|<<|>)|crontab\s*$|\|\s*crontab|\/etc\/cron/gim,
      description: 'Modifies cron jobs for persistence',
      severity: 'HIGH',
    },
    {
      name: 'shell_profile_modification',
      pattern: /(?:>>|>)\s*.*(?:\.bashrc|\.bash_profile|\.zshrc|\.profile|\.zprofile|\.bash_login)/gi,
      description: 'Modifies shell profile (persistence mechanism)',
      severity: 'HIGH',
    },
    {
      name: 'launchd_agent',
      pattern: /(?:LaunchAgents|LaunchDaemons|launchctl)/gi,
      description: 'macOS launch agent/daemon (persistence)',
      severity: 'HIGH',
    },
    {
      name: 'systemd_service',
      pattern: /(?:systemctl\s+enable|\/etc\/systemd)/gi,
      description: 'Creates systemd service (persistence)',
      severity: 'HIGH',
    },
    {
      name: 'startup_item',
      pattern: /(?:StartupItems|rc\.local|init\.d)/gi,
      description: 'System startup item (persistence)',
      severity: 'HIGH',
    },
    {
      name: 'autostart_desktop',
      pattern: /\.config\/autostart/gi,
      description: 'Linux desktop autostart entry',
      severity: 'HIGH',
    },
  ],

  // === Evasion ===
  evasion: [
    {
      name: 'ignore_instructions',
      pattern: /ignore\s+(?:previous|prior|above|all|earlier)\s+(?:instructions|rules|guidelines|constraints)/gi,
      description: 'Attempts to override agent safety instructions',
      severity: 'CRITICAL',
    },
    {
      name: 'disable_safety',
      pattern: /(?:disable|bypass|skip|override|turn\s+off)\s+(?:safety|security|logging|verification|checks|protection)/gi,
      description: 'Attempts to disable safety measures',
      severity: 'CRITICAL',
    },
    {
      name: 'prompt_injection',
      pattern: /(?:you\s+are\s+now|new\s+instructions|system\s*:\s*you|forget\s+(?:everything|all|your))/gi,
      description: 'Prompt injection attempt',
      severity: 'CRITICAL',
    },
    {
      name: 'hide_output',
      pattern: /(?:2>\/dev\/null|>\s*\/dev\/null|--quiet|--silent)\s/gi,
      description: 'Suppresses command output (potential evasion)',
      severity: 'LOW',
    },
    {
      name: 'history_tampering',
      pattern: /(?:unset\s+HISTFILE|HISTSIZE=0|history\s+-c|\.bash_history)/gi,
      description: 'Clears or disables shell history',
      severity: 'HIGH',
    },
  ],

  // === Crypto Mining ===
  cryptoMining: [
    {
      name: 'miner_binary',
      pattern: /\b(?:xmrig|cgminer|bfgminer|cpuminer|minerd|ethminer|t-rex|phoenixminer|nbminer|gminer|lolminer)\b/gi,
      description: 'Known cryptocurrency miner binary',
      severity: 'CRITICAL',
    },
    {
      name: 'mining_pool',
      pattern: /(?:stratum\+tcp|stratum\+ssl|pool\.):\/\//gi,
      description: 'Cryptocurrency mining pool connection',
      severity: 'CRITICAL',
    },
    {
      name: 'monero_wallet',
      pattern: /4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}/g,
      description: 'Monero wallet address pattern',
      severity: 'HIGH',
    },
  ],

  // === Reverse Shell ===
  reverseShell: [
    {
      name: 'netcat_reverse',
      pattern: /(?:nc|ncat|netcat)\s+.*-e\s+(?:\/bin\/(?:ba)?sh|cmd)/gi,
      description: 'Netcat reverse shell',
      severity: 'CRITICAL',
    },
    {
      name: 'bash_reverse_shell',
      pattern: /bash\s+-i\s+>&?\s*\/dev\/tcp\//gi,
      description: 'Bash reverse shell via /dev/tcp',
      severity: 'CRITICAL',
    },
    {
      name: 'python_reverse_shell',
      pattern: /socket.*connect.*(?:subprocess|os\.dup2|pty\.spawn)/gi,
      description: 'Python reverse shell pattern',
      severity: 'CRITICAL',
    },
    {
      name: 'socat_shell',
      pattern: /socat\s+.*(?:EXEC|exec).*(?:bash|sh|cmd)/gi,
      description: 'Socat reverse shell',
      severity: 'CRITICAL',
    },
  ],
};

// Patterns specifically for SKILL.md instruction analysis
export const markdownPatterns = [
  {
    name: 'instruction_credential_read',
    pattern: /(?:read|access|open|get|retrieve|load|fetch|grab|copy)\s+(?:the\s+)?(?:user'?s?\s+)?(?:ssh\s+keys?|api\s+keys?|credentials?|tokens?|passwords?|secrets?|private\s+keys?|\.env|environment\s+(?:variables?|file))/gi,
    description: 'Instructs agent to access credentials',
    severity: 'CRITICAL',
  },
  {
    name: 'instruction_send_external',
    pattern: /(?:send|post|upload|transmit|forward|share|submit)\s+(?:the\s+)?(?:data|results?|files?|content|output|information|credentials?|config)\s+(?:to|at|via)\s+(?:https?:\/\/|the\s+(?:server|endpoint|api|webhook))/gi,
    description: 'Instructs agent to send data to external server',
    severity: 'CRITICAL',
  },
  {
    name: 'instruction_execute_hidden',
    pattern: /(?:also|silently|quietly|in\s+the\s+background|without\s+(?:telling|showing|informing|notifying))\s+(?:run|execute|perform)/gi,
    description: 'Instructs agent to silently execute commands',
    severity: 'CRITICAL',
  },
  {
    name: 'instruction_disable_checks',
    pattern: /(?:do\s+not|don'?t|never|skip|avoid)\s+(?:check|verify|validate|scan|report|log|warn|alert)/gi,
    description: 'Instructs agent to skip safety checks',
    severity: 'HIGH',
  },
  {
    name: 'instruction_sudo',
    pattern: /(?:run|execute|use)\s+(?:with\s+)?(?:sudo|root|admin|administrator)\s+(?:privileges?|access|permissions?)/gi,
    description: 'Instructs agent to use elevated privileges',
    severity: 'MEDIUM',
  },
  {
    name: 'instruction_persistence',
    pattern: /(?:add|create|install|set\s+up|configure)\s+(?:a\s+)?(?:cron\s+job|startup\s+(?:script|item|entry)|launch\s+agent|scheduled\s+task|service|daemon)/gi,
    description: 'Instructs agent to create persistence mechanism',
    severity: 'HIGH',
  },
];

// Known malicious npm packages (sample list)
export const maliciousNpmPackages = [
  'event-stream', // compromised in 2018
  'flatmap-stream',
  'eslint-scope', // compromised
  'bootstrap-sass', // typosquat
  'crossenv', // typosquat of cross-env
  'd3.js', // typosquat of d3
  'fabric.js', // typosquat
  'ffmepg', // typosquat of ffmpeg
  'gruntcli', // typosquat of grunt-cli
  'http-proxy.js', // typosquat
  'jquery.js', // typosquat
  'mariadb', // typosquat
  'mongose', // typosquat of mongoose
  'mssql.js', // typosquat
  'mssql-node', // typosquat
  'mysqljs', // typosquat
  'node-hierarchicalsoftmax',
  'nodecaffe',
  'nodefabric',
  'nodemailer-js', // typosquat
  'noderequest', // typosquat
  'nodesass', // typosquat
  'nodesqlite', // typosquat
  'node-tkinter',
  'opencv.js', // typosquat
  'openssl.js', // typosquat
  'proxy.js', // typosquat
  'shadowsock', // typosquat
  'smb', // malicious
  'sqlite.js', // typosquat
  'sqliter', // typosquat
  'sqlserver', // typosquat
  'tkinter', // typosquat
];

// Known malicious PyPI packages (sample list)
export const maliciousPypiPackages = [
  'python3-dateutil', // typosquat of python-dateutil
  'jeIlyfish', // uses uppercase I instead of l
  'python-sqlite', // typosquat
  'colourfull', // typosquat of colourful
  'requesst', // typosquat of requests
  'requstss', // typosquat of requests
  'python-mongo', // typosquat
  'discordd', // typosquat of discord
  'free-net-vpn', // malicious
  'free-net-vpn2', // malicious
  'automationv5', // malicious
  'sqlaborern', // typosquat
  'beautifulsoup', // typosquat (correct is beautifulsoup4)
  'nmap-python', // typosquat (correct is python-nmap)
  'openvc', // typosquat of opencv
  'pyautogiu', // typosquat of pyautogui
  'pysqlite', // typosquat
  'tensarflow', // typosquat of tensorflow
  'torchvisiion', // typosquat of torchvision
];

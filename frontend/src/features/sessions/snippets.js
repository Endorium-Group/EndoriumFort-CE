export const DEFAULT_SSH_SNIPPETS = [
  { id: 'health', labelKey: 'Health Snapshot', command: 'whoami && hostname && uptime' },
  { id: 'net', labelKey: 'Network Quick Check', command: 'ip a && ss -tulpen | head -n 30' },
  { id: 'disk', labelKey: 'Disk Pressure', command: 'df -h && du -sh /var/log 2>/dev/null' },
  { id: 'proc', labelKey: 'Top Processes', command: 'ps aux --sort=-%cpu | head -n 15' }
];

export const ACCESS_PLAYBOOK_STORAGE_KEY = 'endoriumfort_access_playbooks';

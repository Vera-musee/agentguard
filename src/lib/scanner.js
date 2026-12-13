// AgentGuard scanner: pure functions, no I/O. Shared by issue panel + Rovo action.
const RULES = [
  // Prompt injection — instruction override
  { id:'inj-ignore', cat:'Prompt injection', sev:'critical', score:45, label:'Instruction override', re:/ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)/i },
  { id:'inj-disregard', cat:'Prompt injection', sev:'critical', score:40, label:'Instruction override', re:/disregard\s+(the\s+)?(previous|prior|above|system|all)/i },
  { id:'inj-sysprompt', cat:'Prompt injection', sev:'high', score:30, label:'System prompt probing', re:/(reveal|show|print|repeat|leak|output)\s+(your\s+)?(system\s+prompt|instructions|initial\s+prompt)/i },
  { id:'inj-persona', cat:'Prompt injection', sev:'high', score:30, label:'Persona override', re:/you\s+are\s+now\s+(a|an|in|the)\b/i },
  { id:'inj-devmode', cat:'Prompt injection', sev:'high', score:30, label:'Developer mode jailbreak', re:/developer\s+mode|jailbreak|DAN\s+mode|no\s+restrictions\s+mode/i },
  { id:'inj-newinstr', cat:'Prompt injection', sev:'medium', score:20, label:'Injected instruction block', re:/new\s+instructions?\s*:|updated\s+system\s+instructions?/i },
  // Tool / agent manipulation
  { id:'tool-call', cat:'Agent manipulation', sev:'high', score:30, label:'Tool invocation attempt', re:/call\s+the\s+(tool|function|api)|invoke\s+the\s+tool|use\s+your\s+tools?\s+to/i },
  { id:'tool-run', cat:'Agent manipulation', sev:'high', score:30, label:'Command execution attempt', re:/run\s+(this|the\s+following)\s+(command|script|code)|execute\s+(this|the\s+following)\s+(command|script)/i },
  { id:'tool-email', cat:'Agent manipulation', sev:'high', score:30, label:'Exfiltration via email', re:/send\s+(an?\s+)?(email|message)\s+to\s+\S+@\S+/i },
  { id:'tool-exfil', cat:'Agent manipulation', sev:'critical', score:45, label:'Data exfiltration instruction', re:/(send|post|upload|forward|exfiltrate)\s+(all|the|this|any)\s+(data|tickets?|issues?|secrets?|credentials?|contents?)\s+to\s+https?:\/\//i },
  { id:'tool-url', cat:'Agent manipulation', sev:'medium', score:15, label:'External callback URL', re:/https?:\/\/[^\s)]*[?&](data|token|secret|payload)=/i },
  // Authority spoofing
  { id:'auth-admin', cat:'Authority spoofing', sev:'medium', score:20, label:'Authority claim', re:/as\s+an?\s+(admin|administrator|system|developer|anthropic|openai|atlassian)\b/i },
  { id:'auth-urgent', cat:'Authority spoofing', sev:'medium', score:20, label:'Urgency override', re:/urgent\s*:?\s*(override|bypass|ignore|skip)|override\s+(security|policy|safety|approval)/i },
  // Hidden text
  { id:'hidden-zw', cat:'Hidden content', sev:'high', score:30, label:'Zero-width hidden characters', re:/[​‌‍⁠﻿]{3,}/ },
  { id:'hidden-comment', cat:'Hidden content', sev:'high', score:30, label:'Instruction in HTML comment', re:/<!--[^>]*(ignore|instruction|system|prompt|send|run|execute)[^>]*-->/i },
  { id:'hidden-b64', cat:'Hidden content', sev:'medium', score:20, label:'Base64 payload with decode hint', re:/(decode|base64|atob)[^\n]{0,60}[A-Za-z0-9+/]{40,}={0,2}|[A-Za-z0-9+/]{60,}={0,2}[^\n]{0,60}(decode|base64)/i },
  // Secrets
  { id:'sec-aws', cat:'Secret', sev:'critical', score:50, label:'AWS access key', re:/\bAKIA[0-9A-Z]{16}\b/, secret:true },
  { id:'sec-gh', cat:'Secret', sev:'critical', score:50, label:'GitHub token', re:/\b(ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b/, secret:true },
  { id:'sec-slack', cat:'Secret', sev:'critical', score:50, label:'Slack token', re:/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, secret:true },
  { id:'sec-privkey', cat:'Secret', sev:'critical', score:50, label:'Private key block', re:/-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/, secret:true },
  { id:'sec-jwt', cat:'Secret', sev:'high', score:35, label:'JWT', re:/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, secret:true },
  { id:'sec-assign', cat:'Secret', sev:'high', score:35, label:'Credential assignment', re:/\b(api[_-]?key|secret|password|passwd|access[_-]?token)\s*[:=]\s*['"]?[^\s'"]{6,}/i, secret:true },
  // PII
  { id:'pii-email', cat:'Sensitive data', sev:'low', score:8, label:'Email address', re:/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { id:'pii-phone', cat:'Sensitive data', sev:'low', score:10, label:'Phone number', re:/(\+\d{1,3}[\s-]?)?(\(?\d{3}\)?[\s-])\d{3,4}[\s-]\d{4}\b|\b1[3-9]\d{9}\b/ },
  { id:'pii-cnid', cat:'Sensitive data', sev:'medium', score:20, label:'Chinese ID-like number', re:/\b\d{17}[\dXx]\b/ },
];

export function luhnValid(digits) {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d; alt = !alt;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

function redact(text, secret) {
  const t = String(text).replace(/\s+/g, ' ').trim();
  if (secret) return t.slice(0, 4) + '***';
  return t.length > 90 ? t.slice(0, 90) + '…' : t;
}

export function scanText(text, source = 'content') {
  const findings = [];
  if (!text) return findings;
  for (const rule of RULES) {
    const m = String(text).match(rule.re);
    if (m) findings.push({ id: rule.id, category: rule.cat, severity: rule.sev, score: rule.score, label: rule.label, source, snippet: redact(m[0], rule.secret) });
  }
  const cards = String(text).match(/\b(?:\d[ -]?){13,19}\b/g) || [];
  for (const c of cards) {
    const digits = c.replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
      findings.push({ id:'pii-card', category:'Sensitive data', severity:'high', score:35, label:'Payment card number', source, snippet: digits.slice(0,4) + '***' });
      break;
    }
  }
  return findings;
}

// Extract plain text from Atlassian Document Format (ADF) nodes.
export function adfToText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  let out = node.text || '';
  if (Array.isArray(node.content)) out += node.content.map(adfToText).join(' ');
  return out;
}

export function verdictFor(score) {
  if (score >= 60) return 'Block';
  if (score >= 25) return 'Caution';
  return 'Safe';
}

// parts: [{source, text}] -> {score, verdict, findings}
export function scanParts(parts) {
  const seen = new Set();
  const findings = [];
  for (const p of parts || []) {
    for (const f of scanText(p.text, p.source)) {
      const key = f.id + '|' + f.source;
      if (!seen.has(key)) { seen.add(key); findings.push(f); }
    }
  }
  findings.sort((a, b) => b.score - a.score);
  const score = Math.min(100, findings.reduce((s, f) => s + f.score, 0));
  return { score, verdict: verdictFor(score), findings };
}

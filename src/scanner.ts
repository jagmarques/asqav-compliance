// Static-pattern scanner for AI agent governance gaps in Python agent files.

import * as fs from 'fs';
import * as path from 'path';

export interface FileResult {
  filePath: string;
  content: string;
}

interface GovCheck {
  pass: boolean;
  matches: string[];
}

export interface AnalysisResult {
  filePath: string;
  frameworks: string[];
  auditTrail: GovCheck;
  policyEnforcement: GovCheck;
  revocation: GovCheck;
  humanOversight: GovCheck;
  errorHandling: GovCheck;
}

export interface ScanResult {
  files: FileResult[];
  skippedFiles: string[];
}

const FRAMEWORK_ROOTS: readonly string[] = [
  'langchain', 'langgraph', 'crewai', 'openai', 'anthropic', 'autogen',
  'google.generativeai', 'google.genai', 'google.adk', 'smolagents',
  'llama_index', 'haystack', 'semantic_kernel', 'dspy', 'pydantic_ai',
  'claude_agent_sdk', 'agents', 'agno', 'mcp',
];

// Dependency and cache dirs only; source dirs like build/dist must be scanned
const IGNORED_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', '__pycache__', '.venv', 'venv', '.tox',
  '.mypy_cache', '.pytest_cache',
]);

const FROM_IMPORT_RE: RegExp = /\bfrom\s+([A-Za-z_][\w.]*)\s+import\s+(\([^)]*\)|[^\n;]+)/g;
const IMPORT_RE: RegExp =
  /\bimport\s+([A-Za-z_][\w.]*(?:\s+as\s+\w+)?(?:[^\S\r\n]*,[^\S\r\n]*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)/g;
const DYNAMIC_IMPORT_RE: RegExp = /\b(?:import_module|__import__)\s*\(\s*['"]([A-Za-z_][\w.]*)['"]/g;

const AUDIT_TRAIL_PATTERNS: RegExp[] = [
  /\bimport\s+asqav\b/,
  /\bfrom\s+asqav\b/,
  /\basqav\s*\./,
  /\.sign\s*\(/,
  /\baudit_trail/i,
  /\blog_action/i,
  /\baction_log/i,
  /\baudit_log/i,
  /\blogging\.getLogger\b/,
  /\blogger\s*\.\s*\w+\s*\(/,
];

const POLICY_PATTERNS: RegExp[] = [
  /\brate_limit\b/i,
  /\bratelimit\b/i,
  /\bpolicy/i,
  /\bscope\b/i,
  /\ballowed_actions\b/i,
  /\baction_gate\b/i,
  /\bguard/i,
  /\bpermission/i,
  /\brestrict/i,
  /\bwhitelist/i,
  /\ballowlist/i,
  /\bmax_iterations\b/i,
  /\bmax_steps\b/i,
  /\btimeout/i,
];

const REVOCATION_PATTERNS: RegExp[] = [
  /\brevoke/i,
  /\bdisable/i,
  /\bkill_switch\b/i,
  /\bkillswitch\b/i,
  /\bsuspend/i,
  /\bshutdown/i,
  /\bterminate/i,
  /\bemergency_stop\b/i,
  /\bcircuit_breaker\b/i,
];

const HUMAN_OVERSIGHT_PATTERNS: RegExp[] = [
  /\bhuman_in_the_loop\b/i,
  /\bhuman_in_loop\b/i,
  /\bhitl/i,
  /\bapproval/i,
  /\bapprove/i,
  /\bmulti_party\b/i,
  /\brequire_approval\b/i,
  /\bmanual_review\b/i,
  /\bhuman_review\b/i,
  /\bconfirm_action\b/i,
  /\bawait_confirmation\b/i,
  /\bhuman_oversight\b/i,
];

const TRY_PATTERN: RegExp = /^[^\S\r\n]*try\b[^\S\r\n]*:/m;
const EXCEPT_PATTERN: RegExp = /^[^\S\r\n]*except\b/m;

function consumeString(source: string, start: number, out: string[], blank: boolean): number {
  const quote: string = source[start];
  const triple: boolean = source.startsWith(quote.repeat(3), start);
  const delim: string = triple ? quote.repeat(3) : quote;
  const copy = (text: string): void => {
    if (blank) {
      out.push(text.replace(/[^\n]/g, ' '));
    } else {
      out.push(text);
    }
  };
  copy(delim);
  let i: number = start + delim.length;
  while (i < source.length) {
    const ch: string = source[i];
    if (ch === '\\' && i + 1 < source.length) {
      copy(source.slice(i, i + 2));
      i += 2;
      continue;
    }
    if (source.startsWith(delim, i)) {
      copy(delim);
      return i + delim.length;
    }
    if (!triple && ch === '\n') {
      return i;
    }
    copy(ch);
    i++;
  }
  return i;
}

function stripPython(source: string, blankStrings: boolean): string {
  const out: string[] = [];
  let i: number = 0;
  while (i < source.length) {
    const ch: string = source[i];
    if (ch === '#') {
      while (i < source.length && source[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      i = consumeString(source, i, out, blankStrings);
      continue;
    }
    out.push(ch);
    i++;
  }
  return out.join('');
}

// Strips comments and string literals so checks inspect code tokens only
export function stripPythonStringsAndComments(source: string): string {
  return stripPython(source, true);
}

export function frameworkRoot(moduleName: string): string | null {
  for (const root of FRAMEWORK_ROOTS) {
    if (
      moduleName === root ||
      moduleName.startsWith(`${root}.`) ||
      moduleName.startsWith(`${root}_`)
    ) {
      return root;
    }
  }
  return null;
}

function addFramework(found: string[], moduleName: string): void {
  const root: string | null = frameworkRoot(moduleName);
  if (root && !found.includes(root)) {
    found.push(root);
  }
}

function addFromImport(found: string[], moduleName: string, names: string): void {
  if (moduleName === 'google') {
    for (const name of names.replace(/[()]/g, '').split(',')) {
      const base: string = name.trim().split(/\s+as\s+/)[0].trim();
      if (base === 'genai' || base === 'generativeai' || base === 'adk') {
        addFramework(found, `google.${base}`);
      }
    }
    return;
  }
  addFramework(found, moduleName);
}

export function detectFrameworks(content: string): string[] {
  const found: string[] = [];
  const code: string = stripPythonStringsAndComments(content);
  const fromMatches: IterableIterator<RegExpMatchArray> = code.matchAll(FROM_IMPORT_RE);
  for (const match of fromMatches) {
    addFromImport(found, match[1], match[2]);
  }
  const withoutFrom: string = code.replace(FROM_IMPORT_RE, (m: string) => ' '.repeat(m.length));
  for (const match of withoutFrom.matchAll(IMPORT_RE)) {
    for (const part of match[1].split(',')) {
      addFramework(found, part.trim().split(/\s+as\s+/)[0].trim());
    }
  }
  // Dynamic imports keep their string argument, so scan comment-free source
  const commentFree: string = stripPython(content, false);
  for (const match of commentFree.matchAll(DYNAMIC_IMPORT_RE)) {
    addFramework(found, match[1]);
  }
  return found;
}

// Fence paths past any inner backtick run
function codeSpan(value: string): string {
  const flat: string = value.replace(/[\r\n]+/g, ' ');
  const runs: RegExpMatchArray | null = flat.match(/`+/g);
  const longest: number = runs ? Math.max(...runs.map((r: string) => r.length)) : 0;
  const fence: string = '`'.repeat(longest + 1);
  return `${fence} ${flat} ${fence}`;
}

function isWithin(parent: string, child: string): boolean {
  const rel: string = path.relative(parent, child);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

// Canonicalizes scan root and rejects symlink or escaping roots
export function resolveScanRoot(workspace: string, scanPath: string): string {
  const workspaceLex: string = path.resolve(workspace);
  const fullLex: string = path.resolve(workspaceLex, scanPath);
  const stat: fs.Stats = fs.lstatSync(fullLex);
  if (stat.isSymbolicLink()) {
    throw new Error(`scan-path is a symbolic link: ${fullLex}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`scan-path is not a directory: ${fullLex}`);
  }
  const workspaceReal: string = fs.realpathSync(workspaceLex);
  const fullReal: string = fs.realpathSync(fullLex);
  const lexInside: boolean = fullLex === workspaceLex || isWithin(workspaceLex, fullLex);
  const realInside: boolean = fullReal === workspaceReal || isWithin(workspaceReal, fullReal);
  if (lexInside && !realInside) {
    throw new Error(`scan-path resolves outside the workspace: ${fullLex}`);
  }
  return fullReal;
}

function walkDir(dirPath: string, results: FileResult[], skippedFiles: string[]): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch (err: unknown) {
    const message: string = err instanceof Error ? err.message : String(err);
    throw new Error(`Unable to read directory ${dirPath}: ${message}`);
  }

  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const fullPath: string = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORED_DIRS.has(entry.name)) {
        walkDir(fullPath, results, skippedFiles);
      }
      continue;
    }
    if (!entry.name.endsWith('.py')) continue;
    readCandidate(fullPath, results, skippedFiles);
  }
}

function readCandidate(fullPath: string, results: FileResult[], skippedFiles: string[]): void {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(fullPath);
  } catch (err: unknown) {
    skippedFiles.push(fullPath);
    return;
  }
  if (!stat.isFile() || stat.size > 1024 * 1024) {
    skippedFiles.push(fullPath);
    return;
  }
  let content: string;
  try {
    content = fs.readFileSync(fullPath, 'utf-8');
  } catch (err: unknown) {
    skippedFiles.push(fullPath);
    return;
  }
  if (detectFrameworks(content).length > 0) {
    results.push({ filePath: fullPath, content });
  }
}

export function scanDirectoryDetailed(dirPath: string): ScanResult {
  let lstat: fs.Stats;
  try {
    lstat = fs.lstatSync(dirPath);
  } catch (err: unknown) {
    throw new Error(`scan-path does not exist or is unreadable: ${dirPath}`);
  }
  if (lstat.isSymbolicLink()) {
    throw new Error(`scan-path is a symbolic link: ${dirPath}`);
  }
  if (!lstat.isDirectory()) {
    throw new Error(`scan-path is not a directory: ${dirPath}`);
  }
  const results: FileResult[] = [];
  const skippedFiles: string[] = [];
  walkDir(dirPath, results, skippedFiles);
  return { files: results, skippedFiles };
}

export function scanDirectory(dirPath: string): FileResult[] {
  return scanDirectoryDetailed(dirPath).files;
}

function checkPatterns(patterns: RegExp[], code: string): GovCheck {
  const matches: string[] = [];
  for (const pattern of patterns) {
    const m: RegExpMatchArray | null = code.match(pattern);
    if (m && !matches.includes(m[0].trim())) {
      matches.push(m[0].trim());
    }
  }
  return { pass: matches.length > 0, matches };
}

function checkErrorHandling(code: string): GovCheck {
  const tryMatch: RegExpMatchArray | null = code.match(TRY_PATTERN);
  const exceptMatch: RegExpMatchArray | null = code.match(EXCEPT_PATTERN);
  if (tryMatch && exceptMatch) {
    const tryIndex: number = code.lastIndexOf(tryMatch[0]);
    const exceptIndex: number = code.indexOf(exceptMatch[0]);
    if (tryIndex >= 0 && exceptIndex > tryIndex) {
      return { pass: true, matches: ['try/except'] };
    }
  }
  return { pass: false, matches: [] };
}

export function analyzeFile(filePath: string, content: string): AnalysisResult {
  const frameworks: string[] = detectFrameworks(content);
  const code: string = stripPythonStringsAndComments(content);
  return {
    filePath,
    frameworks,
    auditTrail: checkPatterns(AUDIT_TRAIL_PATTERNS, code),
    policyEnforcement: checkPatterns(POLICY_PATTERNS, code),
    revocation: checkPatterns(REVOCATION_PATTERNS, code),
    humanOversight: checkPatterns(HUMAN_OVERSIGHT_PATTERNS, code),
    errorHandling: checkErrorHandling(code),
  };
}

type CategoryKey = 'auditTrail' | 'policyEnforcement' | 'revocation' | 'humanOversight' | 'errorHandling';

interface CategoryDef {
  key: CategoryKey;
  label: string;
}

interface CategoryTotal {
  pass: number;
  gap: number;
  files: string[];
}

// Ordered governance categories; single source for keys + labels
const GOVERNANCE_CATEGORIES: CategoryDef[] = [
  { key: 'auditTrail', label: 'Audit Trail' },
  { key: 'policyEnforcement', label: 'Policy Enforcement' },
  { key: 'revocation', label: 'Revocation Capability' },
  { key: 'humanOversight', label: 'Human Oversight' },
  { key: 'errorHandling', label: 'Error Handling' },
];

// Empty scan scores 0; missing observations never count as compliance
export function computeScore(results: AnalysisResult[]): number {
  if (results.length === 0) return 0;
  let score: number = 0;
  for (const { key } of GOVERNANCE_CATEGORIES) {
    const passCount: number = results.filter((r: AnalysisResult) => r[key].pass).length;
    score += (passCount / results.length) * 20;
  }
  return Math.round(score);
}

export function countGaps(results: AnalysisResult[]): number {
  let gaps: number = 0;
  for (const r of results) {
    if (!r.auditTrail.pass) gaps++;
    if (!r.policyEnforcement.pass) gaps++;
    if (!r.revocation.pass) gaps++;
    if (!r.humanOversight.pass) gaps++;
    if (!r.errorHandling.pass) gaps++;
  }
  return gaps;
}

export function gateFailed(
  failOnGaps: boolean,
  gapCount: number,
  totalFiles: number,
  skippedCount: number
): boolean {
  if (!failOnGaps) return false;
  return gapCount > 0 || totalFiles === 0 || skippedCount > 0;
}

export function gateFailureMessage(
  gapCount: number,
  totalFiles: number,
  score: number,
  skippedCount: number
): string {
  const reasons: string[] = [];
  if (gapCount > 0) {
    reasons.push(`${gapCount} gap(s) across ${totalFiles} file(s). Score: ${score}/100`);
  }
  if (totalFiles === 0) {
    reasons.push('no agent files were found in the scan path');
  }
  if (skippedCount > 0) {
    reasons.push(`${skippedCount} Python file(s) were skipped`);
  }
  return `AI agent governance scan failed: ${reasons.join('; ')}`;
}

// Prefixes lines the runner would parse as workflow commands
export function sanitizeLogText(text: string): string {
  return text
    .split(/\r?\n/)
    .map((line: string) => (/^\s*::|^\s*##\[/.test(line) ? `\\${line}` : line))
    .join('\n');
}

function warningLines(skippedFiles: string[]): string[] {
  if (skippedFiles.length === 0) return [];
  const lines: string[] = [
    `> **Scan warning:** ${skippedFiles.length} Python file(s) were skipped and could not be inspected.`,
  ];
  for (const filePath of skippedFiles) {
    lines.push(`> - ${codeSpan(filePath)}`);
  }
  lines.push('');
  return lines;
}

export function generateReport(results: AnalysisResult[], skippedFiles: string[] = []): string {
  if (results.length === 0) {
    return [
      '## :shield: AI Agent Governance Report',
      '',
      '**No AI agent framework usage detected.** No Python files importing known agent frameworks (LangChain, CrewAI, OpenAI, Anthropic, AutoGen, etc.) were found in the scanned path.',
      '',
      '> **Scan warning:** no agent files were found, so compliance could not be verified.',
      '',
      ...warningLines(skippedFiles),
      '---',
      '*Powered by [Asqav](https://asqav.com) - AI agent governance made simple.*',
    ].join('\n');
  }

  const totals: Record<CategoryKey, CategoryTotal> = {
    auditTrail: { pass: 0, gap: 0, files: [] },
    policyEnforcement: { pass: 0, gap: 0, files: [] },
    revocation: { pass: 0, gap: 0, files: [] },
    humanOversight: { pass: 0, gap: 0, files: [] },
    errorHandling: { pass: 0, gap: 0, files: [] },
  };

  const categories: CategoryDef[] = GOVERNANCE_CATEGORIES;

  for (const result of results) {
    for (const { key } of categories) {
      if (result[key].pass) {
        totals[key].pass += 1;
      } else {
        totals[key].gap += 1;
        totals[key].files.push(result.filePath);
      }
    }
  }

  const score: number = computeScore(results);

  let badge: string;
  if (score >= 80) {
    badge = ':white_check_mark:';
  } else if (score >= 50) {
    badge = ':warning:';
  } else {
    badge = ':x:';
  }

  const lines: string[] = [];
  lines.push(`## :shield: AI Agent Governance Report`);
  lines.push('');
  lines.push(`| Metric | Value |`);
  lines.push(`|--------|-------|`);
  lines.push(`| **Compliance Score** | ${badge} **${score}/100** |`);
  lines.push(`| **Agent files scanned** | ${results.length} |`);
  lines.push(`| **Frameworks detected** | ${[...new Set(results.flatMap((r: AnalysisResult) => r.frameworks))].join(', ') || 'N/A'} |`);
  lines.push('');
  lines.push(...warningLines(skippedFiles));

  lines.push('### Governance Checks');
  lines.push('');
  lines.push('| Category | Status | Details |');
  lines.push('|----------|--------|---------|');

  const recommendations: Record<CategoryKey, string> = {
    auditTrail:
      'Add `import asqav` and use `asqav.sign()` to create tamper-proof audit trails for agent actions. [Learn more](https://asqav.com/docs/sessions)',
    policyEnforcement:
      'Implement rate limits, scope restrictions, or action gating to control agent behavior. [Learn more](https://asqav.com/docs/agents)',
    revocation:
      'Add a kill switch or revocation mechanism so agents can be disabled in an emergency. [Learn more](https://asqav.com/docs/agents)',
    humanOversight:
      'Add human-in-the-loop approval flows for high-risk agent actions. [Learn more](https://asqav.com/docs/signing-groups)',
    errorHandling:
      'Wrap agent calls in try/except blocks with proper error handling and fallback behavior. [Learn more](https://asqav.com/docs/)',
  };

  for (const { key, label } of categories) {
    const t: CategoryTotal = totals[key];
    const total: number = t.pass + t.gap;
    if (t.gap === 0) {
      lines.push(`| ${label} | :white_check_mark: PASS | ${t.pass}/${total} files covered |`);
    } else {
      lines.push(`| ${label} | :x: GAP | ${t.gap}/${total} files missing coverage |`);
    }
  }

  lines.push('');

  const gapCategories: CategoryDef[] = categories.filter(({ key }: CategoryDef) => totals[key].gap > 0);
  if (gapCategories.length > 0) {
    lines.push('### Recommendations');
    lines.push('');
    for (const { key, label } of gapCategories) {
      lines.push(`- **${label}**: ${recommendations[key]}`);
    }
    lines.push('');
  }

  lines.push('<details>');
  lines.push('<summary>Per-file breakdown</summary>');
  lines.push('');

  for (const result of results) {
    const checks: string[] = categories.map(({ key, label }: CategoryDef) => {
      const status: string = result[key].pass ? ':white_check_mark:' : ':x:';
      return `${status} ${label}`;
    });
    lines.push(`**${codeSpan(result.filePath)}**`);
    lines.push(`- Frameworks: ${result.frameworks.join(', ')}`);
    lines.push(`- ${checks.join(' | ')}`);
    lines.push('');
  }

  lines.push('</details>');
  lines.push('');
  lines.push('---');
  lines.push('*Powered by [Asqav](https://asqav.com) - AI agent governance made simple. Get the full platform for automated compliance, audit trails, and policy enforcement.*');

  return lines.join('\n');
}

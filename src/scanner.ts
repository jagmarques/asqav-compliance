// Static-pattern scanner for AI agent governance gaps in Python agent files.

import * as fs from 'fs';
import * as path from 'path';
import { PythonSource, hasExceptClause, importedModules, readPython } from './python-source';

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

export interface WorkspaceScan {
  results: AnalysisResult[];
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

// Maximum size (in bytes) for a single Python file to be scanned.
export const MAX_FILE_BYTES: number = 1024 * 1024;

// Convert ASCII \b boundaries to Unicode ID_Continue assertions without mutating source text.
function unicodeBoundary(pattern: RegExp): RegExp {
  const source: string = pattern.source
    .replace(/^\\b/, '(?<!\\p{ID_Continue})')
    .replace(/\\b/g, '(?!\\p{ID_Continue})');
  const flags: string = pattern.flags.includes('u') ? pattern.flags : `${pattern.flags}u`;
  return new RegExp(source, flags);
}

function unicodePatterns(patterns: RegExp[]): RegExp[] {
  return patterns.map(unicodeBoundary);
}

const AUDIT_TRAIL_PATTERNS: RegExp[] = unicodePatterns([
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
]);

const POLICY_PATTERNS: RegExp[] = unicodePatterns([
  /\brate_limit\b/i,
  /\bratelimit\b/i,
  /\bpolicy/i,
  /\bscope\b/i,
  /\ballowed_actions\b/i,
  /\baction_gate\b/i,
  /\bguard\b/i,
  /\bpermission/i,
  /\brestrict/i,
  /\bwhitelist/i,
  /\ballowlist/i,
  /\bmax_iterations\b/i,
  /\bmax_steps\b/i,
  /\btimeout\b/i,
]);

const REVOCATION_PATTERNS: RegExp[] = unicodePatterns([
  /\brevoke/i,
  /\bdisabled?\b/i,
  /\bkill_switch\b/i,
  /\bkillswitch\b/i,
  /\bsuspend/i,
  /\bshutdown/i,
  /\bterminate/i,
  /\bemergency_stop\b/i,
  /\bcircuit_breaker\b/i,
]);

const HUMAN_OVERSIGHT_PATTERNS: RegExp[] = unicodePatterns([
  /\bhuman_in_the_loop\b/i,
  /\bhuman_in_loop\b/i,
  /\bhitl/i,
  /\bapproval\b/i,
  /\bapprove/i,
  /\bmulti_party\b/i,
  /\brequire_approval\b/i,
  /\bmanual_review\b/i,
  /\bhuman_review\b/i,
  /\bconfirm_action\b/i,
  /\bawait_confirmation\b/i,
  /\bhuman_oversight\b/i,
]);

function frameworkRoot(moduleName: string): string | null {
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

function detectFrameworks(source: PythonSource): string[] {
  const roots: (string | null)[] = importedModules(source).map(frameworkRoot);
  return [...new Set(roots.filter((root): root is string => root !== null))];
}

// Fence paths past any inner backtick run
function codeSpan(value: string): string {
  const flat: string = value.replace(/[\r\n]+/g, ' ');
  const runs: RegExpMatchArray | null = flat.match(/`+/g);
  const longest: number = runs ? Math.max(...runs.map((r: string) => r.length)) : 0;
  const fence: string = '`'.repeat(longest + 1);
  return `${fence} ${flat} ${fence}`;
}

// True for the folder itself and for everything below it
function contains(parent: string, child: string): boolean {
  const rel: string = path.relative(parent, child);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

// Canonicalizes the scan root and rejects symlink or escaping roots
export function resolveScanRoot(workspace: string, scanPath: string): string {
  const workspaceLex: string = path.resolve(workspace);
  const fullLex: string = path.resolve(workspaceLex, scanPath);
  if (!contains(workspaceLex, fullLex)) {
    throw new Error(`scan-path is outside the workspace: ${fullLex}`);
  }
  const stat: fs.Stats = fs.lstatSync(fullLex);
  if (stat.isSymbolicLink()) {
    throw new Error(`scan-path is a symbolic link: ${fullLex}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`scan-path is not a directory: ${fullLex}`);
  }
  const fullReal: string = fs.realpathSync(fullLex);
  if (!contains(fs.realpathSync(workspaceLex), fullReal)) {
    throw new Error(`scan-path resolves outside the workspace: ${fullLex}`);
  }
  return fullReal;
}

// A link is not followed, so one that can lead to Python code is recorded
function linkHidesCode(fullPath: string, name: string): boolean {
  if (name.endsWith('.py')) return true;
  if (IGNORED_DIRS.has(name)) return false;
  try {
    return fs.statSync(fullPath).isDirectory();
  } catch (err: unknown) {
    // A broken link can point at a folder this checkout lacks
    return true;
  }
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
    const fullPath: string = path.join(dirPath, entry.name);
    if (entry.isSymbolicLink()) {
      if (linkHidesCode(fullPath, entry.name)) skippedFiles.push(fullPath);
      continue;
    }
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
  if (!stat.isFile() || stat.size > MAX_FILE_BYTES) {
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
  if (detectFrameworks(readPython(content)).length > 0) {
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

function checkErrorHandling(source: PythonSource): GovCheck {
  const pass: boolean = hasExceptClause(source);
  return { pass, matches: pass ? ['try/except'] : [] };
}

export function analyzeFile(filePath: string, content: string): AnalysisResult {
  const source: PythonSource = readPython(content);
  const code: string = source.code;
  return {
    filePath,
    frameworks: detectFrameworks(source),
    auditTrail: checkPatterns(AUDIT_TRAIL_PATTERNS, code),
    policyEnforcement: checkPatterns(POLICY_PATTERNS, code),
    revocation: checkPatterns(REVOCATION_PATTERNS, code),
    humanOversight: checkPatterns(HUMAN_OVERSIGHT_PATTERNS, code),
    errorHandling: checkErrorHandling(source),
  };
}

// Names files by their path in the repository, never by the runner's path
export function scanWorkspace(workspaceReal: string, scanRoot: string): WorkspaceScan {
  const inRepository = (filePath: string): string => path.relative(workspaceReal, filePath);
  const scan: ScanResult = scanDirectoryDetailed(scanRoot);
  return {
    results: scan.files.map(({ filePath, content }: FileResult) =>
      analyzeFile(inRepository(filePath), content)
    ),
    skippedFiles: scan.skippedFiles.map(inRepository),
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

function skippedSummary(skippedCount: number): string {
  return `${skippedCount} Python file(s), linked folder(s), or unresolved link(s)`;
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
    reasons.push(`${skippedSummary(skippedCount)} were skipped`);
  }
  return `AI agent governance scan failed: ${reasons.join('; ')}`;
}

function warningLines(skippedFiles: string[]): string[] {
  if (skippedFiles.length === 0) return [];
  const lines: string[] = [
    `> **Scan warning:** ${skippedSummary(skippedFiles.length)} were skipped and could not be inspected.`,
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
  for (const line of warningLines(skippedFiles)) lines.push(line);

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

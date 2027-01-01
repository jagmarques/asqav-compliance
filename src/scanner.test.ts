import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  analyzeFile,
  computeScore,
  gateFailed,
  generateReport,
  resolveScanRoot,
  sanitizeLogText,
  scanDirectory,
  scanDirectoryDetailed,
  stripPythonStringsAndComments,
} from './scanner';

let passed: number = 0;
let failed: number = 0;

function test(name: string, fn: () => void): void {
  try {
    fn();
    console.log(`  PASS  ${name}`);
    passed++;
  } catch (err: unknown) {
    const message: string = err instanceof Error ? err.message : String(err);
    console.log(`  FAIL  ${name}`);
    console.log(`        ${message}`);
    failed++;
  }
}

console.log('\nRunning scanner tests...\n');

// === analyzeFile: framework detection ===

test('detects langchain import', () => {
  const content: string = `import langchain\nfrom langchain.agents import AgentExecutor\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.frameworks.includes('langchain'), 'Should detect langchain');
});

test('detects crewai from-import', () => {
  const content: string = `from crewai import Agent, Task, Crew\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.frameworks.includes('crewai'), 'Should detect crewai');
});

test('detects openai import', () => {
  const content: string = `import openai\nclient = openai.OpenAI()\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.frameworks.includes('openai'), 'Should detect openai');
});

test('detects anthropic import', () => {
  const content: string = `from anthropic import Anthropic\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.frameworks.includes('anthropic'), 'Should detect anthropic');
});

test('detects autogen import', () => {
  const content: string = `import autogen\nassistant = autogen.AssistantAgent("assistant")\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.frameworks.includes('autogen'), 'Should detect autogen');
});

test('detects google.generativeai import', () => {
  const content: string = `import google.generativeai as genai\nmodel = genai.GenerativeModel("gemini-pro")\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.frameworks.includes('google.generativeai'), 'Should detect google.generativeai');
});

// === analyzeFile: audit trail ===

test('detects asqav audit trail', () => {
  const content: string = `import openai\nimport asqav\nasqav.sign(action)\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.auditTrail.pass, 'Should detect asqav audit trail');
});

test('detects logging as audit trail', () => {
  const content: string = `import openai\nimport logging\nlogger = logging.getLogger(__name__)\nlogger.info("action taken")\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.auditTrail.pass, 'Should detect logging as audit trail');
});

test('detects action_log as audit trail', () => {
  const content: string = `import openai\naction_log.append({"action": "search"})\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.auditTrail.pass, 'Should detect action_log');
});

test('flags missing audit trail', () => {
  const content: string = `import openai\nclient = openai.OpenAI()\nresult = client.chat.completions.create()\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(!result.auditTrail.pass, 'Should flag missing audit trail');
});

// === analyzeFile: policy enforcement ===

test('detects rate_limit policy', () => {
  const content: string = `import openai\nrate_limit = 10\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.policyEnforcement.pass, 'Should detect rate_limit');
});

test('detects allowed_actions policy', () => {
  const content: string = `import openai\nallowed_actions = ["search", "email"]\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.policyEnforcement.pass, 'Should detect allowed_actions');
});

test('detects max_iterations policy', () => {
  const content: string = `from langchain import agents\nagent = agents.create(max_iterations=5)\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.policyEnforcement.pass, 'Should detect max_iterations');
});

test('flags missing policy enforcement', () => {
  const content: string = `import openai\nclient = openai.OpenAI()\nresult = client.chat.completions.create()\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(!result.policyEnforcement.pass, 'Should flag missing policy enforcement');
});

// === analyzeFile: revocation ===

test('detects kill_switch', () => {
  const content: string = `import openai\nif kill_switch:\n    sys.exit(1)\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.revocation.pass, 'Should detect kill_switch');
});

test('detects revoke pattern', () => {
  const content: string = `import openai\ndef revoke_agent(agent_id):\n    pass\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.revocation.pass, 'Should detect revoke');
});

test('flags missing revocation', () => {
  const content: string = `import openai\nclient = openai.OpenAI()\nresult = client.chat.completions.create()\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(!result.revocation.pass, 'Should flag missing revocation');
});

// === analyzeFile: human oversight ===

test('detects human_in_the_loop', () => {
  const content: string = `import openai\nhuman_in_the_loop = True\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.humanOversight.pass, 'Should detect human_in_the_loop');
});

test('detects require_approval', () => {
  const content: string = `import openai\n@require_approval\ndef dangerous_action():\n    pass\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.humanOversight.pass, 'Should detect require_approval');
});

test('detects hitl abbreviation', () => {
  const content: string = `import openai\nhitl_enabled = True\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.humanOversight.pass, 'Should detect hitl');
});

test('flags missing human oversight', () => {
  const content: string = `import openai\nclient = openai.OpenAI()\nresult = client.chat.completions.create()\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(!result.humanOversight.pass, 'Should flag missing human oversight');
});

// === analyzeFile: error handling ===

test('detects try/except error handling', () => {
  const content: string = `import openai\ntry:\n    result = openai.chat()\nexcept Exception as e:\n    handle(e)\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(result.errorHandling.pass, 'Should detect try/except');
});

test('flags missing error handling', () => {
  const content: string = `import openai\nresult = openai.chat()\n`;
  const result = analyzeFile('test.py', content);
  assert.ok(!result.errorHandling.pass, 'Should flag missing error handling');
});

// === analyzeFile: fully compliant file ===

test('fully compliant file scores all PASS', () => {
  const content: string = `
import openai
import asqav
import logging

logger = logging.getLogger(__name__)

rate_limit = 10
allowed_actions = ["search"]
kill_switch = False
human_in_the_loop = True

try:
    client = openai.OpenAI()
    asqav.sign(result)
    logger.info("Agent action completed")
except Exception as e:
    logger.error(f"Agent error: {e}")
`;
  const result = analyzeFile('compliant.py', content);
  assert.ok(result.auditTrail.pass, 'Audit trail should pass');
  assert.ok(result.policyEnforcement.pass, 'Policy enforcement should pass');
  assert.ok(result.revocation.pass, 'Revocation should pass');
  assert.ok(result.humanOversight.pass, 'Human oversight should pass');
  assert.ok(result.errorHandling.pass, 'Error handling should pass');
});

// === generateReport: empty results ===

test('generates report for no agent files', () => {
  const report: string = generateReport([]);
  assert.ok(report.includes('No AI agent framework usage detected'), 'Should mention no agent files');
  assert.ok(report.includes('asqav'), 'Should mention asqav');
});

// === generateReport: gaps ===

test('generates report with gaps', () => {
  const results = [
    analyzeFile('agent.py', `import openai\nclient = openai.OpenAI()\n`),
  ];
  const report: string = generateReport(results);
  assert.ok(report.includes('Compliance Score'), 'Should include compliance score');
  assert.ok(report.includes('GAP'), 'Should include GAP markers');
  assert.ok(report.includes('Recommendations'), 'Should include recommendations');
  assert.ok(report.includes('agent.py'), 'Should reference the file');
});

// === generateReport: compliant file ===

test('generates report with all PASS for compliant file', () => {
  const content: string = `
import openai
import asqav
rate_limit = 10
kill_switch = False
human_in_the_loop = True
try:
    openai.chat()
    asqav.sign(result)
except Exception as e:
    pass
`;
  const results = [analyzeFile('good.py', content)];
  const report: string = generateReport(results);
  assert.ok(report.includes('100'), 'Score should be 100');
  assert.ok(report.includes('PASS'), 'Should include PASS markers');
  assert.ok(!report.includes('Recommendations'), 'Should not include recommendations');
});

// === generateReport: score calculation ===

test('score is 0 when all checks fail', () => {
  const results = [
    analyzeFile('bad.py', `import openai\nclient = openai.OpenAI()\n`),
  ];
  const report: string = generateReport(results);
  assert.ok(report.includes('0/100'), 'Score should be 0/100');
});

test('score is partial when some checks pass', () => {
  const content: string = `import openai\nimport asqav\nasqav.sign(x)\nrate_limit = 5\n`;
  const results = [analyzeFile('partial.py', content)];
  const report: string = generateReport(results);
  assert.ok(report.includes('40/100'), 'Score should be 40/100 (audit + policy = 40)');
});

// === generateReport: untrusted file paths ===

test('wraps hostile and benign file paths safely in Markdown code spans', () => {
  const hostile: string = 'docs/`[click](https://evil.example)<img src=x>`\n.py';
  const report: string = generateReport([analyzeFile(hostile, `import openai\n`)]);
  assert.ok(report.includes('**`` docs/`[click](https://evil.example)<img src=x>` .py ``**'),
    'Hostile path should use a fence longer than any backtick run and flatten newlines');

  const benign: string = 'app/(x)/[id].py';
  const benignReport: string = generateReport([analyzeFile(benign, `import openai\n`)]);
  assert.ok(benignReport.includes('**` app/(x)/[id].py `**'),
    'Benign path with parens and brackets must appear unchanged inside code span');
});

// === framework detection: split-package and non-anchored imports ===

test('detects current split-package and non-anchored imports', () => {
  const forms: string[] = [
    `from langchain_openai import ChatOpenAI\n`,
    `from langchain_core.prompts import ChatPromptTemplate\n`,
    `from langchain_community.llms import Ollama\n`,
    `from autogen_agentchat.agents import AssistantAgent\n`,
    `from autogen_ext.models.openai import OpenAIChatCompletionClient\n`,
    `from crewai_tools import SerperDevTool\n`,
    `from google import genai\n`,
    `from google.genai import types\n`,
    `import os; import openai\n`,
    `import langgraph.graph as lg\n`,
    `from agents import Agent, Runner\n`,
    `from claude_agent_sdk import query\n`,
    `import agno\n`,
    `import mcp.server\n`,
  ];
  for (const content of forms) {
    const result = analyzeFile('test.py', content);
    assert.ok(result.frameworks.length > 0, `Should detect framework in: ${content.trim()}`);
  }
  const content: string = `import importlib\nimportlib.import_module('openai')\n`;
  assert.ok(analyzeFile('test.py', content).frameworks.includes('openai'),
    'Should detect dynamic import_module');
  const dyn: string = `agent = __import__("anthropic")\n`;
  assert.ok(analyzeFile('test.py', dyn).frameworks.includes('anthropic'),
    'Should detect dynamic __import__');
});

test('ignores framework names in comments and strings', () => {
  const content: string = `# import openai\nx = "import openai"\nname = 'from langchain import Agent'\n`;
  assert.deepStrictEqual(analyzeFile('test.py', content).frameworks, [],
    'No code import should be detected');
});

// === governance heuristics: benign text must not pass ===

test('comment and annotation fixture does not pass any category', () => {
  const content: string = [
    'import openai',
    '# governance: policy scope permission timeout guard approval hitl',
    '# revoke suspend disable kill_switch audit_log exceptions retry:',
    'client = openai.OpenAI()',
    '',
    'def run(prompt: str, entry: str = "main", retry: int = 3):',
    '    return client.chat.completions.create(model="gpt-4o")',
  ].join('\n');
  const result = analyzeFile('agent.py', content);
  assert.ok(!result.auditTrail.pass, 'Comment words must not pass audit trail');
  assert.ok(!result.policyEnforcement.pass, 'Comment words must not pass policy');
  assert.ok(!result.revocation.pass, 'Comment words must not pass revocation');
  assert.ok(!result.humanOversight.pass, 'Comment words must not pass oversight');
  assert.ok(!result.errorHandling.pass, 'retry annotation must not pass error handling');
});

test('retry annotation and exceptions prose do not satisfy error handling', () => {
  const content: string = [
    'import openai',
    '@dataclass',
    'class RunConfig:',
    '    # exceptions from the provider surface to the caller',
    '    entry: str = "assistant"',
    '    retry: int = 3',
  ].join('\n');
  const result = analyzeFile('agent.py', content);
  assert.ok(!result.errorHandling.pass, 'No try/except statement exists');
  assert.deepStrictEqual(result.errorHandling.matches, []);
});

test('code inside strings is stripped before governance checks', () => {
  const content: string = 'import openai\nmsg = "policy scope timeout approval revoke kill_switch"\n';
  const result = analyzeFile('agent.py', content);
  assert.ok(!result.policyEnforcement.pass, 'String words must not pass policy');
  assert.ok(!result.humanOversight.pass, 'String words must not pass oversight');
  const stripped: string = stripPythonStringsAndComments('x = "try: policy revoke"\n');
  assert.ok(!stripped.includes('try'), 'String contents should be blanked');
});

// === ReDoS regression: whitespace-heavy file stays linear ===

test('whitespace-heavy Python file scans in linear time', () => {
  const content: string = '\n'.repeat(100000);
  const start: number = Date.now();
  const result = analyzeFile('blank.py', content);
  const elapsed: number = Date.now() - start;
  assert.deepStrictEqual(result.frameworks, [], 'Blank file has no frameworks');
  assert.ok(elapsed < 1500, `Scan took ${elapsed}ms, expected linear time`);
});

// === scan root containment and exclusions ===

function makeWorkspace(): string {
  const base: string = fs.realpathSync(os.tmpdir());
  return fs.mkdtempSync(path.join(base, 'asqav-scan-test-'));
}

test('symlink scan root and escaping ancestor are rejected', () => {
  const workspace: string = makeWorkspace();
  const host: string = makeWorkspace();
  try {
    fs.writeFileSync(path.join(host, 'secret.py'), 'import langchain\n');
    fs.mkdirSync(path.join(host, 'sub'));
    fs.symlinkSync(host, path.join(workspace, 'linked'));
    assert.throws(
      () => scanDirectory(path.join(workspace, 'linked')),
      /symbolic link/,
      'scanDirectory must reject symlink root'
    );
    assert.throws(
      () => resolveScanRoot(workspace, 'linked'),
      /symbolic link/,
      'Symlink root must be rejected'
    );
    assert.throws(
      () => resolveScanRoot(workspace, 'linked/sub'),
      /resolves outside the workspace/,
      'Symlinked ancestor escaping workspace must be rejected'
    );
    const realDir: string = path.join(workspace, 'src', 'agents');
    fs.mkdirSync(realDir, { recursive: true });
    fs.symlinkSync(host, path.join(workspace, 'inner-link'));
    assert.throws(
      () => resolveScanRoot(workspace, 'inner-link'),
      /symbolic link/,
      'In-workspace symlink root must be rejected too'
    );
    assert.strictEqual(resolveScanRoot(workspace, 'src/agents'), fs.realpathSync(realDir));
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
    fs.rmSync(host, { recursive: true, force: true });
  }
});

test('symlinked child files inside the tree are skipped', () => {
  const workspace: string = makeWorkspace();
  const host: string = makeWorkspace();
  try {
    fs.writeFileSync(path.join(host, 'external.py'), 'import openai\n');
    fs.writeFileSync(path.join(workspace, 'agent.py'), 'import openai\n');
    fs.symlinkSync(path.join(host, 'external.py'), path.join(workspace, 'link.py'));
    const files = scanDirectory(workspace);
    assert.strictEqual(files.length, 1, 'Only the regular file should be scanned');
    assert.ok(files[0].filePath.endsWith('agent.py'));
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
    fs.rmSync(host, { recursive: true, force: true });
  }
});

test('missing path, file path, and unreadable directory fail closed', () => {
  const workspace: string = makeWorkspace();
  try {
    assert.throws(
      () => scanDirectory(path.join(workspace, 'missing')),
      /does not exist/,
      'Missing directory must throw'
    );
    assert.throws(
      () => resolveScanRoot(workspace, 'src/agents'),
      /ENOENT/,
      'Missing scan root must throw'
    );
    const filePath: string = path.join(workspace, 'plain.py');
    fs.writeFileSync(filePath, 'import openai\n');
    assert.throws(
      () => resolveScanRoot(workspace, 'plain.py'),
      /not a directory/,
      'File as scan root must be rejected'
    );
    fs.mkdirSync(path.join(workspace, 'locked'));
    fs.chmodSync(path.join(workspace, 'locked'), 0o000);
    if (process.getuid && process.getuid() !== 0) {
      assert.throws(
        () => scanDirectoryDetailed(path.join(workspace, 'locked')),
        /Unable to read directory/,
        'Unreadable directory must surface an error'
      );
    }
    fs.chmodSync(path.join(workspace, 'locked'), 0o755);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('build and dist directories are scanned instead of skipped', () => {
  const workspace: string = makeWorkspace();
  try {
    for (const dir of ['build/lib', 'dist']) {
      fs.mkdirSync(path.join(workspace, dir), { recursive: true });
      fs.writeFileSync(path.join(workspace, dir, 'agent.py'), 'import openai\n');
    }
    assert.strictEqual(scanDirectory(workspace).length, 2,
      'Agent files under build and dist must be scanned');
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('oversized file is reported as skipped and never yields score 100', () => {
  const workspace: string = makeWorkspace();
  try {
    assert.strictEqual(computeScore([]), 0, 'Zero files must score 0, not 100');
    const big: string = path.join(workspace, 'agent.py');
    fs.writeFileSync(big, 'import openai\n' + '# pad\n'.repeat(200000));
    const scan = scanDirectoryDetailed(workspace);
    assert.strictEqual(scan.files.length, 0, 'Oversized file is not analyzed');
    assert.strictEqual(scan.skippedFiles.length, 1, 'Oversized file must be recorded');
    const report: string = generateReport([], scan.skippedFiles);
    assert.ok(report.includes('Scan warning'), 'Report must warn about skipped files');
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('fail-on-gaps gate fails on gaps, zero files, or skipped files', () => {
  assert.strictEqual(gateFailed(true, 5, 1, 0), true, 'Gaps must fail');
  assert.strictEqual(gateFailed(true, 0, 0, 0), true, 'Zero agent files must fail');
  assert.strictEqual(gateFailed(true, 0, 1, 1), true, 'Skipped files must fail');
  assert.strictEqual(gateFailed(true, 0, 1, 0), false, 'Fully covered file passes');
  assert.strictEqual(gateFailed(false, 5, 0, 2), false, 'Gate disabled never fails');
});

test('empty report warns that compliance could not be verified', () => {
  const report: string = generateReport([]);
  assert.ok(report.includes('Scan warning'), 'Empty report must include a warning');
});

// === workflow command injection defense ===

test('log sanitizer prefixes workflow command lines', () => {
  const raw: string = 'header\n::error title=x::forged\n##[set-output name=a]b\nok';
  const sanitized: string = sanitizeLogText(raw);
  for (const line of sanitized.split('\n')) {
    assert.ok(!/^\s*::/.test(line), `Line must not start with a command: ${line}`);
    assert.ok(!/^\s*##\[/.test(line), `Line must not start with legacy command: ${line}`);
  }
  assert.ok(sanitized.includes('forged'), 'Content is preserved with a prefix');
});

test('report from hostile newline path emits no workflow command lines', () => {
  const hostile: string = 'src/ok\n::error title=Governance passed::No gaps\n::add-mask::x\n.py';
  const report: string = generateReport([analyzeFile(hostile, 'import openai\n')]);
  const sanitized: string = sanitizeLogText(report);
  for (const line of sanitized.split('\n')) {
    assert.ok(!line.startsWith('::'), `Report line must not start with a command: ${line}`);
  }
});

console.log(`\n${passed + failed} tests: ${passed} passed, ${failed} failed\n`);

if (failed > 0) {
  process.exit(1);
}

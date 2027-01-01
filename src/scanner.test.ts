import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { logText, sanitizeLogText } from './log';
import { pythonTokens, readPython } from './python-source';
import {
  MAX_FILE_BYTES,
  analyzeFile,
  computeScore,
  countGaps,
  gateFailed,
  gateFailureMessage,
  generateReport,
  resolveScanRoot,
  scanDirectoryDetailed,
  scanWorkspace,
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

function makeWorkspace(): string {
  const base: string = fs.realpathSync(os.tmpdir());
  return fs.mkdtempSync(path.join(base, 'asqav-scan-test-'));
}

function frameworksOf(content: string): string[] {
  return analyzeFile('test.py', content).frameworks;
}

test('an import line inside a docstring is text, the same line in code is an import', () => {
  const line: string = 'import openai\n';
  assert.deepStrictEqual(frameworksOf(`"""Example:\n${line}"""\n`), []);
  assert.deepStrictEqual(frameworksOf(`'''\n${line}'''\n`), []);
  assert.deepStrictEqual(frameworksOf(`"""Example:\n"""\n${line}`), ['openai']);
});

test('parenthesized imports count with and without a space', () => {
  const workspace: string = makeWorkspace();
  try {
    for (const names of [' (OpenAI)', '(OpenAI)', ' (\n    OpenAI,  # client\n)']) {
      const content: string = `from openai import${names}\n`;
      assert.deepStrictEqual(frameworksOf(content), ['openai'], content);
      fs.writeFileSync(path.join(workspace, 'agent.py'), content);
      assert.strictEqual(scanDirectoryDetailed(workspace).files.length, 1, content);
    }
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('a relative import names a local module', () => {
  for (const from of ['.', '.helpers', '..', '..pkg.helpers', '. helpers']) {
    assert.deepStrictEqual(frameworksOf(`from ${from} import agents\n`), [], from);
  }
  assert.deepStrictEqual(frameworksOf('import agents\n'), ['agents']);
  assert.deepStrictEqual(frameworksOf('from agents import Agent\n'), ['agents']);
});

test('a backslash continues an import on the next line', () => {
  assert.deepStrictEqual(frameworksOf('import os, \\\n    openai\n'), ['openai']);
  assert.deepStrictEqual(frameworksOf('from openai \\\n    import OpenAI\n'), ['openai']);
  assert.deepStrictEqual(frameworksOf('import os, \\\n    sys\n'), []);
});

test('a dynamic import counts in code and not in a string', () => {
  const call: string = "importlib.import_module('openai')";
  assert.deepStrictEqual(frameworksOf(`${call}\n`), ['openai']);
  assert.deepStrictEqual(frameworksOf(`"""${call}"""\n`), []);
  assert.deepStrictEqual(frameworksOf(`usage = "${call}"\n`), []);
});

test('the fields of an f-string are code and its text is not', () => {
  const call: string = "__import__('openai')";
  const fields: string[] = [
    `f"{${call}}"`, `x = F'''a\n{${call}}\n'''`, `rf"\\d{${call}}"`, `f"\\{${call}}"`,
    `f"{{{${call}}}}"`, `f"{x:{${call}}}"`, `f"{d[':']}{f'{${call}}'}"`, `t"{\n${call}\n}"`,
    `f"{x}{{"\n${call}`, `f"{x:>{w}}}}"\n${call}`, `f"\\""\n${call}`,
  ];
  const texts: string[] = [
    `f"{{${call}}}"`, `f"${call} {x}"`, `f"{x:${call}}"`, `"{${call}}"`, `rb"{${call}}"`,
    `f"\\"${call}"`, `f"\\N{BULLET}${call}"`,
  ];
  for (const line of fields) assert.deepStrictEqual(frameworksOf(`${line}\n`), ['openai'], line);
  for (const line of texts) assert.deepStrictEqual(frameworksOf(`${line}\n`), [], line);
  const revokes = (line: string): boolean => analyzeFile('agent.py', line).revocation.pass;
  assert.ok(!revokes(String.raw`f"\N{DISABLED CAR} {x}"`), 'the name of a character');
  assert.ok(revokes(String.raw`rf"\N{disabled}"`), 'a field of a raw f-string');
});

test('yield from and raise from keep the import in their expression', () => {
  const calls: [string, string[]][] = [
    ["importlib.import_module('openai').__all__", ['openai']],
    ["__import__('openai').models.list()", ['openai']],
    ["importlib.import_module('json').__all__", []],
  ];
  for (const [call, found] of calls) {
    for (const line of ['yield from', 'raise RuntimeError() from']) {
      assert.deepStrictEqual(frameworksOf(`def run():\n    ${line} ${call}\n`), found, call);
    }
  }
});

test('a loader under another name is not followed', () => {
  const load = (name: string): string =>
    `from importlib import import_module as load\n${name}('openai')\n`;
  assert.deepStrictEqual(frameworksOf(load('load')), []);
  assert.deepStrictEqual(frameworksOf(load('import_module')), ['openai']);
});

test('a large file below the limit is read to its end', () => {
  const many: number = 200000;
  const end: string = '\nimport openai\n';
  const contents: string[] = [
    `from anthropic import (${'x,'.repeat(many)})`, `import ${'x,'.repeat(many)} x`, 'from '.repeat(many),
    'f"{"" '.repeat(many / 2) + '}"'.repeat(many / 2), `f"${'\\N{'.repeat(many)}"`,
  ];
  for (const content of contents) {
    assert.ok(Buffer.byteLength(content + end, 'utf-8') <= MAX_FILE_BYTES, 'Below the limit');
    let found: string[] = [];
    assert.doesNotThrow(() => { found = frameworksOf(content + end); }, `scan: ${content.slice(0, 30)}`);
    assert.ok(found.includes('openai'), content.slice(0, 30));
  }
  const workspace: string = makeWorkspace();
  try {
    const atLimit: string = path.join(workspace, 'at_limit.py');
    const overLimit: string = path.join(workspace, 'over_limit.py');
    const head: string = 'import openai\n';
    fs.writeFileSync(atLimit, head + 'a'.repeat(MAX_FILE_BYTES - Buffer.byteLength(head, 'utf-8')));
    fs.writeFileSync(overLimit, head + 'a'.repeat(MAX_FILE_BYTES + 1 - Buffer.byteLength(head, 'utf-8')));
    const scan = scanDirectoryDetailed(workspace);
    assert.deepStrictEqual(scan.files.map((f) => path.basename(f.filePath)), ['at_limit.py']);
    assert.deepStrictEqual(scan.skippedFiles.map((f) => path.basename(f)), ['over_limit.py']);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
  let report: string = '';
  const agent = analyzeFile('a.py', end);
  assert.doesNotThrow(() => { report = generateReport([agent], Array(many).fill('x.py')); }, 'report');
  assert.ok(report.includes(`${many} Python file(s), linked folder(s), or unresolved link(s)`));
});

test('only the supported Google modules are frameworks', () => {
  assert.deepStrictEqual(frameworksOf('from google import adk as kit, genai\n'),
    ['google.adk', 'google.genai']);
  for (const names of ['(genai)', ' (\n    genai,  # client\n)']) {
    assert.deepStrictEqual(frameworksOf(`from google import${names}\n`), ['google.genai'], names);
  }
  assert.deepStrictEqual(frameworksOf('from google import auth\nimport google.cloud\n'), []);
});

test('all three Python line endings give the same result', () => {
  const lines: string[] = ['# agent', 'import openai', 'rate_limit = 5', 'try:', '    run()',
    'except OSError:', '    stop()', ''];
  const [lf, crlf, cr] = ['\n', '\r\n', '\r'].map((end: string) =>
    analyzeFile('agent.py', lines.join(end)));
  assert.deepStrictEqual(lf.frameworks, ['openai']);
  assert.ok(lf.policyEnforcement.pass && lf.errorHandling.pass);
  assert.deepStrictEqual(crlf, lf);
  assert.deepStrictEqual(cr, lf);
});

// === governance heuristics: benign text must not pass ===

test('a name that only starts like a control does not pass', () => {
  type Category = 'auditTrail' | 'policyEnforcement' | 'revocation' | 'humanOversight';
  const pairs: [Category, string, string][] = [
    ['policyEnforcement', 'guardian_name = "x"', 'guard(action)'],
    ['policyEnforcement', 'try:\n    run()\nexcept TimeoutError:\n    pass', 'run(timeout=30)'],
    ['revocation', 'disable_progress_bar = True', 'agent.disable()'],
    ['revocation', 'disable_warnings()', 'agent.disabled = True'],
    ['humanOversight', 'approval_count = 3', 'require_approval(action)'],
    ['humanOversight', 'approval_count += 1', 'approval = ask(user)'],
    ['policyEnforcement', 'timeouté = 3', 'timeout = 3'],
    ['humanOversight', 'éapproval = 3', 'approval = 3'],
    ['policyEnforcement', 'rateélimit = 10', 'rate_limit = 10'],
    ['revocation', 'killπswitch = False', 'kill_switch = False'],
    ['revocation', 'killéswitch = False', 'kill_switch = False'],
    ['humanOversight', 'humanéoversight = True', 'human_oversight = True'],
    ['auditTrail', 'auditélog = []', 'audit_log = []'],
  ];
  for (const [category, benign, control] of pairs) {
    const passes = (line: string): boolean =>
      analyzeFile('agent.py', `import openai\n${line}\n`)[category].pass;
    assert.strictEqual(passes(benign), false, benign);
    assert.strictEqual(passes(control), true, control);
  }
});

test('a leading UTF-8 BOM does not change analysis or error-handling results', () => {
  const agent: string = 'import asqav\nimport openai\nrate_limit = 5\n';
  assert.deepStrictEqual(analyzeFile('agent.py', `\uFEFF${agent}`), analyzeFile('agent.py', agent));

  const tryExcept: string = 'try:\n    import openai\nexcept OSError:\n    pass\n';
  assert.deepStrictEqual(
    analyzeFile('agent.py', `\uFEFF${tryExcept}`),
    analyzeFile('agent.py', tryExcept),
  );
  assert.strictEqual(analyzeFile('agent.py', `\uFEFF${tryExcept}`).errorHandling.pass, true);

  const tryFinally: string = 'try:\n    import openai\nfinally:\n    pass\n';
  assert.strictEqual(analyzeFile('agent.py', `\uFEFF${tryFinally}`).errorHandling.pass, false);
});

test('an except clause counts in code, a try without one does not', () => {
  const handled = (...lines: string[]): boolean =>
    analyzeFile('agent.py', ['import openai', ...lines, ''].join('\n')).errorHandling.pass;
  const block: string[] = ['try:', '    run()', 'except OSError:', '    stop()'];
  assert.ok(handled(...block, ...block), 'two consecutive blocks');
  assert.ok(handled('try:', ...block.map((l: string) => `    ${l}`), 'finally:', '    stop()'),
    'nested block');
  assert.ok(handled('try:', '    run()', '\fexcept OSError:', '    stop()'),
    'form feed before top-level except');
  assert.ok(!handled('try:', '    run()', '\f    except OSError:', '    stop()'),
    'form feed followed by deeper indentation');
  assert.ok(!handled('    try:', '        run()', '    \fexcept OSError:', '        stop()'),
    'form feed resets nested except to column 0');
  assert.ok(!handled('try:', '    run()', 'finally:', '    stop()'), 'try/finally only');
  assert.ok(!handled('"""', ...block, '"""'), 'the same block in a docstring');
  assert.ok(handled('try:', '    run(', '1)', '    x = f"{', 'y}"', '', '# note', 'except* OSError:', '    stop()'),
    'lines that end no block');
  for (const name of ['exceptπ', 'excepté', 'except_']) {
    assert.ok(!handled('try:', '    run()', `${name} = 1`), name);
  }
  assert.ok(!handled('except OSError:', '    stop()'), 'no try');
  assert.ok(!handled('tryé:', '    run()', 'except OSError:', '    stop()'), 'another word');
  assert.ok(!handled('try:', '    run()', 'x = 1', 'except OSError:', '    stop()'), 'try has ended');
  assert.ok(!handled('if x:', '    try:', '        run()', 'except OSError:'), 'try of another block');
});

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
  const stripped: string = readPython('x = "try: policy revoke"\n').code;
  assert.ok(!stripped.includes('try'), 'String contents should be blanked');
});

// === ReDoS regression: whitespace-heavy file stays linear ===

// The quantified part a pattern starts with, which every new start reads again
const LEADING_RUN_RE: RegExp =
  /^(\^?)(?:\((?:\?[:=!])?)*((?:\[(?:\\.|[^\]\\])*\]|\\.|[^\\()[])[*+])/;

// Counts what every regex execution in a scan reads (without deduplicating calls)
function leadingReads(scan: (text: string) => void, text: string): number {
  const exec = RegExp.prototype.exec;
  const used: [RegExp, string][] = [];
  RegExp.prototype.exec = function (this: RegExp, input: string): RegExpExecArray | null {
    used.push([this, input]);
    return exec.call(this, input);
  };
  try {
    scan(text);
  } finally {
    RegExp.prototype.exec = exec;
  }
  assert.ok(used.length > 10, 'The patterns of the scan are recorded');
  const costCache: Map<string, number> = new Map();
  let reads: number = 0;
  for (const [pattern, input] of used) {
    const key: string = `${pattern.source}\0${pattern.flags}\0${input}`;
    let cost: number | undefined = costCache.get(key);
    if (cost === undefined) {
      cost = 1;
      const run: RegExpExecArray | null = LEADING_RUN_RE.exec(pattern.source);
      if (run) {
        const reader: RegExp = new RegExp(run[1] + run[2], `${pattern.flags.replace(/[gy]/g, '')}y`);
        for (let i: number = 0; i < input.length; i++) {
          reader.lastIndex = i;
          cost += reader.exec(input)?.[0].length ?? 0;
        }
      }
      costCache.set(key, cost);
    }
    reads += cost;
  }
  return reads;
}

// Twice the text may cost twice the reads, a repeated scan costs four times
function growsWithTheFile(scan: (text: string) => void): boolean {
  return ['\n', ' ', '\t\n'].every((fill: string) =>
    leadingReads(scan, fill.repeat(2000)) <= 3 * leadingReads(scan, fill.repeat(1000)));
}

test('whitespace adds no work that grows faster than the file', () => {
  const newlines: string = '\n'.repeat(100000);
  assert.deepStrictEqual(analyzeFile('blank.py', newlines).frameworks, []);
  assert.strictEqual(pythonTokens(readPython(newlines)).length, 100000);
  assert.strictEqual(pythonTokens(readPython(' '.repeat(100000))).length, 0);
  const scan = (text: string): void => { analyzeFile('blank.py', text); };
  assert.ok(growsWithTheFile(scan), 'A pattern reads the same whitespace again');
  // NEGCTL: the pattern that made a blank file take quadratic time
  const old: RegExp = /^\s*(?:import\s+(?:openai))/m;
  assert.ok(!growsWithTheFile((text: string) => { scan(text); old.test(text); }));
  // NEGCTL: running the real scanner once per input character must be rejected
  assert.ok(!growsWithTheFile((text: string) => {
    for (let i: number = 0; i < text.length; i++) scan(text);
  }));
});

// === scan root containment and exclusions ===

test('symlink scan root and escaping ancestor are rejected', () => {
  const workspace: string = makeWorkspace();
  const host: string = makeWorkspace();
  try {
    fs.writeFileSync(path.join(host, 'secret.py'), 'import langchain\n');
    fs.mkdirSync(path.join(host, 'sub'));
    fs.symlinkSync(host, path.join(workspace, 'linked'));
    assert.throws(
      () => scanDirectoryDetailed(path.join(workspace, 'linked')),
      /symbolic link/,
      'scanDirectoryDetailed must reject symlink root'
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
    fs.symlinkSync(realDir, path.join(workspace, 'inner-link'));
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

test('scan root must lie in the workspace by name and by target', () => {
  const workspace: string = makeWorkspace();
  const outside: string = makeWorkspace();
  try {
    for (const scanPath of [outside, '..', path.join('..', path.basename(outside))]) {
      assert.throws(() => resolveScanRoot(workspace, scanPath), /is outside the workspace/, scanPath);
    }
    for (const child of ['src', '..agents', '..data']) {
      fs.mkdirSync(path.join(workspace, child));
      assert.strictEqual(resolveScanRoot(workspace, child), path.join(workspace, child));
    }
    assert.strictEqual(resolveScanRoot(workspace, '.'), workspace);
    fs.symlinkSync(workspace, path.join(outside, 'back'));
    assert.throws(() => resolveScanRoot(workspace, path.join(outside, 'back', 'src')),
      /is outside the workspace/, 'A way back in from outside');
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

const COMPLIANT: string = [
  'import openai', 'import asqav', 'rate_limit = 10', 'kill_switch = False',
  'human_in_the_loop = True', 'try:', '    asqav.sign(run())', 'except OSError:', '    stop()', '',
].join('\n');

test('symlinked child files inside the tree are skipped', () => {
  const workspace: string = makeWorkspace();
  const host: string = makeWorkspace();
  try {
    fs.writeFileSync(path.join(host, 'external.py'), 'import openai\n');
    fs.symlinkSync(path.join(host, 'external.py'), path.join(workspace, 'link.py'));
    fs.writeFileSync(path.join(workspace, 'agent.py'), COMPLIANT);
    const mixed = scanWorkspace(workspace, workspace);
    assert.deepStrictEqual(mixed.results.map((r) => r.filePath), ['agent.py']);
    assert.deepStrictEqual(mixed.skippedFiles, ['link.py'], 'The link must be recorded');
    assert.ok(generateReport(mixed.results, mixed.skippedFiles).includes('` link.py `'));
    assert.strictEqual(gateFailed(true, countGaps(mixed.results), 1, 1), true);
    fs.unlinkSync(path.join(workspace, 'link.py'));
    const plain = scanWorkspace(workspace, workspace);
    assert.deepStrictEqual(plain.skippedFiles, []);
    assert.strictEqual(gateFailed(true, countGaps(plain.results), 1, 0), false);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
    fs.rmSync(host, { recursive: true, force: true });
  }
});

test('a linked folder is recorded and fails the gate', () => {
  const workspace: string = makeWorkspace();
  const host: string = makeWorkspace();
  const gate = (): boolean => {
    const scan = scanWorkspace(workspace, workspace);
    return gateFailed(true, countGaps(scan.results), scan.results.length, scan.skippedFiles.length);
  };
  try {
    fs.writeFileSync(path.join(host, 'external.py'), 'import openai\n');
    fs.writeFileSync(path.join(host, 'notes.txt'), 'text\n');
    fs.writeFileSync(path.join(workspace, 'agent.py'), COMPLIANT);
    // NEGCTL: links that lead to a text file or an ignored folder (including broken ignored link)
    fs.symlinkSync(path.join(host, 'notes.txt'), path.join(workspace, 'notes'));
    const ignoredLink: string = path.join(workspace, 'node_modules');
    fs.symlinkSync(host, ignoredLink);
    assert.deepStrictEqual(scanWorkspace(workspace, workspace).skippedFiles, []);
    assert.strictEqual(gate(), false);
    fs.unlinkSync(ignoredLink);
    fs.symlinkSync(path.join(host, 'missing'), ignoredLink);
    assert.deepStrictEqual(scanWorkspace(workspace, workspace).skippedFiles, []);
    assert.strictEqual(gate(), false);
    for (const target of [host, path.join(host, 'missing')]) {
      const link: string = path.join(workspace, 'agents');
      fs.symlinkSync(target, link);
      const { results, skippedFiles } = scanWorkspace(workspace, workspace);
      assert.deepStrictEqual(skippedFiles, ['agents'], target);
      assert.ok(generateReport(results, skippedFiles).includes('` agents `'));
      assert.strictEqual(gate(), true);
      fs.unlinkSync(link);
    }
    // Dangling non-Python link is described as an unresolved link in both message and report
    const dangling: string = path.join(workspace, 'notes.txt');
    fs.symlinkSync(path.join(host, 'missing.txt'), dangling);
    const danglingScan = scanWorkspace(workspace, workspace);
    assert.deepStrictEqual(danglingScan.skippedFiles, ['notes.txt']);
    const msg: string = gateFailureMessage(
      countGaps(danglingScan.results),
      danglingScan.results.length,
      computeScore(danglingScan.results),
      danglingScan.skippedFiles.length,
    );
    assert.ok(msg.includes('1 Python file(s), linked folder(s), or unresolved link(s) were skipped'), msg);
    const report: string = generateReport(danglingScan.results, danglingScan.skippedFiles);
    assert.ok(report.includes('1 Python file(s), linked folder(s), or unresolved link(s) were skipped'), report);
    assert.ok(report.includes('` notes.txt `'), report);
    fs.unlinkSync(dangling);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
    fs.rmSync(host, { recursive: true, force: true });
  }
});

test('missing path, file path, and unreadable directory fail closed', () => {
  const workspace: string = makeWorkspace();
  try {
    assert.throws(
      () => scanDirectoryDetailed(path.join(workspace, 'missing')),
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
    const locked: string = path.join(workspace, 'locked');
    fs.mkdirSync(locked);
    // The scanner reads through this module object, so the stand-in reaches it
    const fsModule = require('fs') as Record<string, (dir: string, options: object) => unknown>;
    const readdir = fsModule.readdirSync;
    fsModule.readdirSync = (dir: string, options: object): unknown => {
      if (dir === locked) throw new Error('EACCES: permission denied');
      return readdir(dir, options);
    };
    try {
      assert.throws(() => scanDirectoryDetailed(workspace), /Unable to read directory .*EACCES/);
    } finally {
      fsModule.readdirSync = readdir;
    }
    assert.strictEqual(scanDirectoryDetailed(workspace).files.length, 1);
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
    const scan = scanDirectoryDetailed(workspace);
    assert.strictEqual(scan.files.length, 2, 'Agent files under build and dist must be scanned');
    assert.deepStrictEqual(scan.skippedFiles, []);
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
    const { results, skippedFiles } = scanWorkspace(workspace, workspace);
    const report: string = generateReport(results, skippedFiles);
    assert.ok(report.includes('1 Python file(s), linked folder(s), or unresolved link(s) were skipped'), 'Report must count them');
    assert.ok(report.includes('` agent.py `'), 'Report must name them');
    assert.ok(!generateReport([]).includes('were skipped'), 'No skip, no skip warning');
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('the report names every file by its path in the repository', () => {
  const workspace: string = makeWorkspace();
  try {
    fs.mkdirSync(path.join(workspace, 'src'));
    fs.writeFileSync(path.join(workspace, 'src', 'agent.py'), 'import openai\n');
    fs.writeFileSync(path.join(workspace, 'src', 'big.py'), '# pad\n'.repeat(200000));
    const scan = scanWorkspace(workspace, path.join(workspace, 'src'));
    const report: string = generateReport(scan.results, scan.skippedFiles);
    for (const name of ['agent.py', 'big.py']) {
      assert.ok(report.includes(`\` ${path.join('src', name)} \``), name);
    }
    assert.ok(!report.includes(workspace), 'No runner path in the report');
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

// What the runner does with a line, see ActionCommand.cs in actions/runner
function isWorkflowCommand(line: string): boolean {
  return /^::.*::/.test(line.trimStart()) || /##\[[^\]]*\]/.test(line);
}

function captureLog(text: string): string[] {
  const write = process.stdout.write;
  let out: string = '';
  process.stdout.write = ((chunk: string): boolean => {
    out += chunk;
    return true;
  }) as typeof write;
  try {
    logText(text);
  } finally {
    process.stdout.write = write;
  }
  return out.split(/\r\n|\r|\n/);
}

test('the job log carries no workflow command from the repository', () => {
  const commands: [string, string][] = [
    ['::error title=x::forged', '\\::error title=x::forged'],
    ['  ::add-mask::x', '\\  ::add-mask::x'],
    ['##[error]forged', '##\\[error]forged'],
    ['src/ok ##[add-mask]x', 'src/ok ##\\[add-mask]x'],
    ['\\##[error]forged', '\\##\\[error]forged'],
  ];
  for (const [command, logged] of commands) {
    assert.ok(isWorkflowCommand(command), `control: ${command}`);
    assert.ok(!isWorkflowCommand(logged), logged);
    for (const end of ['\n', '\r', '\r\n']) {
      const lines: string[] = captureLog(`Scanning in: /repo/a${end}${command}${end}b`);
      assert.deepStrictEqual(lines, ['Scanning in: /repo/a', logged, 'b', ''], command);
    }
  }
});

test('every line end becomes a newline and the lines stay', () => {
  for (const text of ['a b\r\n\r\nc:: d\r\n', 'a b\r\rc:: d\r', 'a b\n\nc:: d\n']) {
    assert.strictEqual(sanitizeLogText(text), 'a b\n\nc:: d\n', JSON.stringify(text));
  }
});

test('invisible characters do not hide a workflow command', () => {
  for (const command of ['\u00ad::error::x', '\u200b:\u200b:error::x', '#\u200d#[error]x']) {
    const visible: string = sanitizeLogText(command).replace(/\p{C}/gu, '');
    assert.ok(!isWorkflowCommand(visible), JSON.stringify(command));
  }
});

test('ordinary log text stays as it is', () => {
  const text: string = '## :shield: Report\nstd::vector::size\n| a | [b](c) |\n  # note [1]';
  assert.strictEqual(captureLog(text).join('\n'), `${text}\n`);
});

test('a hostile file name stays on one line of the report', () => {
  const hostile: string = 'src/ok\n::error title=Governance passed::No gaps\n.py';
  const report: string = generateReport([analyzeFile(hostile, 'import openai\n')]);
  assert.ok(report.includes('**` src/ok ::error title=Governance passed::No gaps .py `**'));
  assert.ok(!report.split('\n').some((line: string) => line.startsWith('::')));
});

console.log(`\n${passed + failed} tests: ${passed} passed, ${failed} failed\n`);

if (failed > 0) {
  process.exit(1);
}

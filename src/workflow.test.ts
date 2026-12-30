import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';

const workflowPath: string = path.join(__dirname, '..', '.github', 'workflows', 'ci.yml');
const workflow: string = fs.readFileSync(workflowPath, 'utf8');
const refs: string[] = [...workflow.matchAll(/^\s*(?:-\s*)?uses:\s*(\S+)/gm)].map((m) => m[1]);

assert.ok(/^permissions:\n  contents: read$/m.test(workflow), 'Workflow must declare contents: read');
assert.ok(refs.length > 0, 'Expected action references');
for (const ref of refs) {
  assert.ok(/^[^@\s]+@[0-9a-f]{40}$/.test(ref), `Action reference must pin a full SHA: ${ref}`);
}

console.log(`workflow pins: ${refs.length} action refs pinned`);

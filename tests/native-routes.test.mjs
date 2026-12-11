import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync,
  readdirSync, rmSync, writeFileSync,
} from 'node:fs';
import { open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import extension from '../extension.js';

const cli = fileURLToPath(new URL('../chkpt', import.meta.url));
const when = '2026-01-01T00:00:00.000Z';
const goal = 'trace a lost edit';
const startedAt = '2026-01-01T00:04:32.000Z';
const bytes = Buffer.from([0xff, 0, 0x1b, 0x0a]);
const digest = data => createHash('sha256').update(data).digest('hex');
let home, store;
const prior = new Map();

before(() => {
  home = mkdtempSync(join(tmpdir(), 'native routes-'));
  store = join(home, 'state');
  for (const [key, value] of Object.entries({ HOME: home, CHKPT_STORE: store,
    CHKPT_CLI: undefined, PYTHONDONTWRITEBYTECODE: '1' })) {
    prior.set(key, process.env[key]);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
after(() => {
  for (const [key, value] of prior) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  rmSync(home, { recursive: true, force: true });
});

function run(...args) {
  return JSON.parse(execFileSync(cli, args, { cwd: home, encoding: 'utf8' }));
}

// Only the OMP event/entry boundary is simulated. appendEntry returns void, as
// in OMP; the producer must find and seal the real row in this journal itself.
async function session({ enroll = true, kind = 'main', pin = false, whileFlushing } = {}) {
  const id = randomUUID();
  const dir = join(home, id);
  const project = join(dir, 'project');
  mkdirSync(project, { recursive: true });
  const work = join(project, 'working.bin');
  writeFileSync(work, bytes);
  chmodSync(work, 0o644);
  const artifact = join(dir, 'release.bin');
  const pins = [];
  if (pin) {
    writeFileSync(artifact, bytes, { mode: 0o600 });
    pins.push('--artifact', 'release.bin', artifact, digest(bytes));
  }
  if (enroll) run('enroll', id, '--root', project, ...pins);

  const journal = join(dir, 'session.jsonl');
  const header = { type: 'session', version: 3, id, cwd: project, timestamp: when };
  writeFileSync(journal, JSON.stringify(header) + '\n', { mode: 0o600 });
  const branch = [];
  const leaf = () => branch.at(-1) ?? null;
  let seq = 0;
  function append(fields) {
    const row = { id: (++seq).toString(16).padStart(8, '0'), parentId: leaf()?.id ?? null,
      timestamp: when, ...fields };
    branch.push(row);
    appendFileSync(journal, JSON.stringify(row) + '\n');
  }
  const note = () => append({ type: 'custom', customType: 'operator-note', data: { note: 'other work' } });
  append({ type: 'message', message: { role: 'user', content: 'Save this context.', timestamp: Date.parse(when) } });
  append({ type: 'message', message: { role: 'assistant', provider: 'openai', api: 'openai-responses',
    model: 'fixture', content: [{ type: 'text', text: 'Ready.' }], stopReason: 'stop', timestamp: Date.parse(when) } });

  const handlers = new Map();
  const commands = new Map();
  const ctx = { agent: { kind, id: kind === 'main' ? 'Main' : 'advisor', name: kind, depth: 0 },
    sessionManager: { getSessionId: () => id, getSessionFile: () => journal, getLeafEntry: leaf,
      getLeafId: () => leaf()?.id ?? null, getBranch: () => branch.slice(),
      async ensureOnDisk() {
        const file = await open(journal, 'r+');
        try { await file.sync(); } finally { await file.close(); }
        if (leaf()?.customType === 'chkpt.files.v1') {
          whileFlushing?.({ id, journal, note, selectParent: () => branch.pop() });
        }
      } } };
  await extension({
    on(type, handler) { const list = handlers.get(type) ?? []; list.push(handler); handlers.set(type, list); },
    registerCommand(name, command) { commands.set(name, command); },
    appendEntry(customType, data) { append({ type: 'custom', customType, data }); },
  });
  for (const h of handlers.get('session_start') ?? []) await h({ type: 'session_start' }, ctx);
  async function result(input) {
    const event = { ...input, type: 'tool_result' };
    for (const h of handlers.get('tool_result') ?? []) {
      const patch = await h(event, ctx);
      for (const key of ['content', 'details', 'isError']) if (patch?.[key] !== undefined) event[key] = patch[key];
    }
    return event;
  }
  const bindings = () => readFileSync(journal, 'utf8').trimEnd().split('\n').map(row => JSON.parse(row))
    .filter(row => row.type === 'custom' && row.customType === 'chkpt.files.v1');
  const published = join(store, 'checkpoints', id);
  return { id, dir, work, journal, artifact, result, bindings, note,
    events: () => existsSync(published) ? readdirSync(published) : [] };
}

function direct(overrides = {}) {
  return { toolName: 'checkpoint', toolCallId: 'direct', input: { goal }, isError: false,
    details: { goal, startedAt }, content: [{ type: 'text', text: 'Checkpoint: ' + goal }], ...overrides };
}
function command(tool, inner, exitCode = 0, mode = 'execute') {
  return { tool, mode, exitCode, inner };
}
function bash(toolCommands, isError = false) {
  return { toolName: 'bash', toolCallId: 'shell', input: { command: 'sh investigate.sh' }, isError,
    details: { toolCommands }, content: [{ type: 'text', text: isError ? 'Command exited with code 7' : 'done' }] };
}
const checkpoint = () => command('checkpoint', { goal, startedAt });
const rewind = () => command('rewind', { report: 'edit located', rewound: true });

function recovered(s, result, expectedBytes, committedPrefix) {
  const receipt = result.details?.file_checkpoint;
  assert.ok(receipt, 'the native result must supply the archive locator and its digest');
  const rows = s.bindings();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, receipt.event_id);
  assert.equal(rows[0].data.label, goal);
  assert.deepEqual(s.events(), [receipt.event_id], 'publish exactly one event');
  const prefix = committedPrefix ?? readFileSync(s.journal);
  writeFileSync(s.work, 'new bytes after the checkpoint');
  const dest = join(s.dir, 'recovered');
  const restored = run('restore', receipt.archive, receipt.sha256, dest);
  assert.equal(restored.session_id, s.id);
  assert.equal(restored.event_id, rows[0].id);
  assert.equal(restored.parent_id, rows[0].parentId);
  assert.equal(restored.capture_id, rows[0].data.capture_id);
  assert.equal(restored.files_sha256, rows[0].data.files_sha256);
  assert.equal(restored.journal_sha256, digest(prefix));
  assert.deepEqual(readFileSync(join(dest, 'project', 'working.bin')), expectedBytes);
  assert.deepEqual(readFileSync(join(dest, 'session.jsonl')), prefix, 'restore the populated journal through the binding');
}
function noCapture(s, result) {
  assert.equal(result.details?.file_checkpoint, undefined);
  assert.deepEqual(s.bindings(), []);
  assert.deepEqual(s.events(), []);
}
function captureError(result) {
  assert.equal(result.isError, true);
  assert.equal(result.details?.file_checkpoint, undefined);
  assert.match(result.content.map(c => c.text).join('\n'), /file checkpoint.*fail/i);
}

test('a direct checkpoint retains its native goal and timestamp and yields restorable bytes', async () => {
  const s = await session();
  const result = await s.result(direct());
  assert.equal(result.isError, false);
  assert.equal(result.details.goal, goal);
  assert.equal(result.details.startedAt, startedAt);
  recovered(s, result, bytes);
});

test('a failed native checkpoint does not produce a file checkpoint', async () => {
  const s = await session();
  const result = await s.result(direct({ details: undefined, isError: true,
    content: [{ type: 'text', text: 'Checkpoint already active.' }] }));
  assert.equal(result.isError, true);
  noCapture(s, result);
});

test('Bash publishes the last successful checkpoint exactly once, despite a nonzero outer status', async () => {
  const s = await session();
  await s.result(direct({ parentToolCallId: 'shell' }));
  const atCommit = Buffer.from([0, 0x56, 0xff]);
  writeFileSync(s.work, atCommit);
  const commands = [command('checkpoint', { goal: 'earlier', startedAt: when }), checkpoint(),
    command('rewind', {}, 1), command('checkpoint', undefined, 0, 'help')];
  const native = structuredClone(commands);
  const result = await s.result(bash(commands, true));
  assert.equal(result.isError, true, 'the outer shell error is still an error');
  assert.deepEqual(result.details.toolCommands, native, 'OMP can still interpret the native checkpoint');
  recovered(s, result, atCommit);
});

test('last-success rewind, help, failed dispatches and unrelated calls do not create file checkpoints', async () => {
  const s = await session();
  const cases = [
    bash([checkpoint(), rewind(), command('checkpoint', {}, 1)]),
    bash([command('checkpoint', undefined, 0, 'help')]), bash([command('checkpoint', {}, 1)], true),
    { ...bash([]), input: { command: 'echo checkpoint' } },
    { ...bash([checkpoint()]), toolName: 'custom-script' },
    direct({ toolName: 'rewind', input: { report: 'done' }, details: rewind().inner }),
  ];
  for (const event of cases) {
    const native = structuredClone(event.details);
    const result = await s.result(event);
    noCapture(s, result);
    assert.equal(result.isError, event.isError);
    assert.deepEqual(result.details, native);
  }
});

test('unenrolled main sessions and enrolled depth-zero subagents keep native behavior only', async () => {
  for (const options of [{ enroll: false }, { kind: 'sub' }]) {
    const s = await session(options);
    for (const event of [direct(), bash([checkpoint()])]) {
      const result = await s.result(event);
      assert.equal(result.isError, false);
      noCapture(s, result);
    }
  }
});

test('changed pinned bytes fail closed even when Bash carries multiple successful domain dispatches', async () => {
  const s = await session({ pin: true });
  writeFileSync(s.artifact, 'not the enrolled release');
  const directResult = await s.result(direct());
  captureError(directResult);
  noCapture(s, directResult);

  const read = command('read', { path: 'notes' });
  const result = await s.result(bash([read, checkpoint(), rewind(), checkpoint()], true));
  captureError(result);
  noCapture(s, result);
  // Unlike a direct call, OMP commits an exit-0 checkpoint/rewind dispatch even
  // when Bash failed. No earlier success may become the fallback after failure.
  const commands = result.details.toolCommands;
  assert.ok(commands.some(c => c.tool === 'read' && c.exitCode === 0));
  assert.ok(!commands.some(c => ['checkpoint', 'rewind'].includes(c.tool) && c.mode === 'execute' && c.exitCode === 0));
});

test('an in-memory binding is not success when the persisted journal belongs to a different session', async () => {
  const s = await session();
  const rows = readFileSync(s.journal, 'utf8').trimEnd().split('\n');
  rows[0] = JSON.stringify({ ...JSON.parse(rows[0]), id: randomUUID() });
  writeFileSync(s.journal, rows.join('\n') + '\n');
  captureError(await s.result(direct()));
  assert.deepEqual(s.events(), []);
});

test('moving the active leaf while prepare is outstanding cannot bind a different parent', async () => {
  const s = await session();
  const pending = s.result(direct());
  s.note();
  const result = await pending;
  captureError(result);
  noCapture(s, result);
});

test('a later descendant keeps the checkpoint valid without entering its restored journal', async () => {
  let prefix;
  const s = await session({ whileFlushing({ journal, note }) {
    prefix = readFileSync(journal);
    note();
  } });
  const result = await s.result(direct());
  const last = JSON.parse(readFileSync(s.journal, 'utf8').trimEnd().split('\n').at(-1));
  assert.equal(last.customType, 'operator-note');
  assert.equal(last.parentId, result.details?.file_checkpoint?.event_id);
  assert.equal(result.isError, false);
  recovered(s, result, bytes, prefix);
});

test('switching to a sibling branch or replacing enrollment during capture cannot report success', async () => {
  for (const whileFlushing of [
    ({ selectParent, note }) => { selectParent(); note(); },
    ({ id }) => run('enroll', id), // replace the scope with a rootless enrollment
  ]) {
    const s = await session({ whileFlushing });
    captureError(await s.result(direct()));
    assert.deepEqual(s.events(), []);
  }
});

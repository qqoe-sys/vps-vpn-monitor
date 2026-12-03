'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { deleteExitRule } = require('../src/core/exit-access');

// Фейковый sh: запоминает скрипты и отвечает на `ufw show added` заданным текстом.
function fakeSh(added) {
  const scripts = [];
  const sh = async (_exit, script) => { scripts.push(script); return script.includes('ufw show added') ? added : ''; };
  return { sh, scripts };
}

test('exit-access: deleteExitRule — absent, если правила нет', async () => {
  const f = fakeSh('Added user rules:\nufw allow from 203.0.113.9 to any port 443 proto tcp\n');
  assert.equal(await deleteExitRule(f.sh, {}, '203.0.113.10', 443), 'absent');
  assert.ok(!f.scripts.some((s) => s.includes('ufw delete')));
});

test('exit-access: deleteExitRule — removed, если правило есть', async () => {
  const f = fakeSh('Added user rules:\nufw allow from 203.0.113.10 to any port 443 proto tcp\n');
  assert.equal(await deleteExitRule(f.sh, {}, '203.0.113.10', 443), 'removed');
  assert.ok(f.scripts.some((s) => s.includes('ufw delete allow from 203.0.113.10 to any port 443 proto tcp')));
});

test('exit-access: deleteExitRule — плохой адрес или порт отклоняются до команды', async () => {
  const f = fakeSh('');
  await assert.rejects(deleteExitRule(f.sh, {}, '1.2.3.4; reboot', 443));
  await assert.rejects(deleteExitRule(f.sh, {}, '1.2.3.4', '443; x'));
  assert.equal(f.scripts.length, 0);
});

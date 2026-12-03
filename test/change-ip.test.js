'use strict';
// Тесты шагов мастера «Сменить IP входа». Серверов нет: фейковый мир отвечает на скрипты
// по маркерам `# step:…` и по полю "action" в base64-запросе к cascade-tune.py.
const test = require('node:test');
const assert = require('node:assert/strict');
const { runSteps } = require('../src/core/provision/runner');
const { buildChangeIpSteps } = require('../src/core/change-ip/steps');

const OLD = '203.0.113.10'; // текущий адрес входа (server.host)
const NEW = '203.0.113.50'; // новый адрес, на который переезжаем
const EXIT = '198.51.100.20';
const ruleOf = (ip) => `allow from ${ip} to any port 443 proto tcp`;
const guardOf = (ip) => `vpsmon-exit-guard-${ip.replace(/\./g, '-')}-443`;

const okProbe = () => ({ ok: true, probes: [{ inbound: 'inbound-443', sni: 'near.com', http: '204', exitIp: EXIT, ok: true, fromSource: true }] });
const failProbe = { ok: false, probes: [
  { inbound: 'inbound-443', sni: 'near.com', http: '204', exitIp: EXIT, ok: true, fromSource: true },
  { inbound: 'inbound-8443', sni: 'near.com', http: '000', exitIp: '', ok: false, fromSource: true },
] };
const notFromSource = { ok: false, probes: [
  { inbound: 'inbound-443', sni: 'near.com', http: '204', exitIp: EXIT, ok: false, fromSource: false },
] };

// Фейковые вход и выход. Выход хранит правила UFW и защитные таймеры, чтобы проверять итоговое состояние.
// Выход пускает адрес только по правилу UFW: до exit-allow новый адрес туда не достучится
// (так и на настоящем сервере). precheck-source и apply смотрят на правила выхода.
// exitBlocked — выход не открывается даже с правилом (сеть хостера, фильтр по пути).
function world({
  addrs = [OLD, NEW], internet = true, exitBlocked = false, probe = okProbe(), loginFail = false, trusted = [],
  rules = [], guards = [], chooseNull = false, apply = { ok: true, changes: ['exit: sendThrough -> x'], deadman: 600 },
  rollback = { ok: true, restored: 'config.json.bak' }, confirm = { ok: true }, tuneGuard = false, currentSni = 'cur.example', failOn = null,
} = {}) {
  const log = [];
  const exitRules = new Set(rules);
  const exitGuards = new Set(guards);
  const exitOpen = (ip) => !exitBlocked && exitRules.has(ruleOf(ip));
  const trust = [...trusted]; // файл доверия программы
  const connect = async (target, auth) => {
    log.push({ host: target.host, kind: 'connect', auth: auth.password ? 'password' : 'key', keyPath: auth.keyPath });
    return {
      exec: async (cmd) => {
        const m = cmd.match(/echo (\S+) \| base64 -d(?: \| (?:timeout \d+ )?(?:bash|python3 - (\S+)))?/);
        const script = m ? Buffer.from(m[1], 'base64').toString() : cmd;
        const req = m?.[2] ? JSON.parse(Buffer.from(m[2], 'base64').toString()) : null;
        log.push({ host: target.host, kind: 'exec', script, req });
        if (failOn && script.includes(failOn)) return 'сбой\n@@rc=1\n';
        const reply = (obj) => `${JSON.stringify(obj)}\n@@rc=0\n`;
        // --- выход ---
        if (script.includes('# step:exit-check')) {
          const g = script.match(/systemctl is-active (\S+)\.timer/)[1];
          return `Added user rules:\n${[...exitRules].map((r) => `ufw ${r}\n`).join('')}@@guard=${exitGuards.has(g) ? 'active' : 'inactive'}\n@@rc=0\n`;
        }
        if (script.includes('# step:exit-allow')) {
          exitGuards.add(script.match(/--unit=(\S+)/)[1]);
          exitRules.add(script.match(/\nufw (allow [^\n]+)\n/)[1]);
          return 'ok\n@@rc=0\n';
        }
        if (script.includes('# step:exit-undo')) {
          exitRules.delete(script.match(/ufw delete (allow .+?) \|\|/)[1]);
          exitGuards.delete(script.match(/systemctl stop (\S+)\.timer/)[1]);
          return '@@rc=0\n';
        }
        if (script.includes('# step:exit-release')) {
          exitGuards.delete(script.match(/systemctl stop (\S+)\.timer/)[1]);
          const r = script.match(/grep -qxF 'ufw (allow [^']+)'/)[1];
          return exitRules.has(r) ? '@@rc=0\n' : '@E:exit_rule_gone\n@@rc=1\n';
        }
        if (script.includes('# step:exit-delete-rule')) {
          exitRules.delete(script.match(/ufw delete (allow .+)/)[1].trim());
          return 'ok\n@@rc=0\n';
        }
        if (script.includes('# step:exit-delete')) {
          return `Added user rules:\n${[...exitRules].map((r) => `ufw ${r}\n`).join('')}@@rc=0\n`;
        }
        // --- вход ---
        if (script.includes('# step:sni-probe')) {
          const list = req.subnetScan
            ? [{ domain: 'near.com', ms: 5, tls13: true, h2: true, x25519: true, redirect: false, sameNet: true },
              ...req.candidates.map((d) => ({ domain: d, ms: 50, tls13: true, h2: true, x25519: true, redirect: false }))]
            : req.candidates.map((d) => ({ domain: d, ms: 5, tls13: true, h2: true, x25519: true, redirect: false }));
          return reply(list);
        }
        if (script.includes('# step:tune-guard')) return `${tuneGuard ? 'active' : 'inactive'}\n@@rc=0\n`;
        if (script.includes('# step:host-keys')) {
          return 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA root@vps\necdsa-sha2-nistp256 AAAAE2VjZHNh root@vps\n@@rc=0\n';
        }
        if (req?.action === 'addrs') return reply({ ok: true, addrs });
        if (req?.action === 'plan') {
          return reply({ ok: true, now: {
            inbounds: [{ tag: 'inbound-443', port: 443, serverNames: [currentSni] }],
            link: { tag: 'exit', network: 'tcp', flow: 'xtls-rprx-vision', port: 443 },
          }, changes: [] });
        }
        if (req?.action === 'precheck-source') {
          const exitOk = exitOpen(req.sourceIp);
          return reply({ ok: exitOk && internet, exit: exitOk, internet });
        }
        // apply строкой — «сырой» ответ без JSON (обрыв, трассировка Python).
        if (req?.action === 'apply') {
          if (typeof apply === 'string') return apply;
          // Как cascade-tune: precheck_source после правила на выходе, до записи бэкапа.
          if (req.sourceIp && !exitOpen(req.sourceIp)) return reply({ ok: false, error: `@E:source_no_exit|${req.sourceIp}` });
          return reply(apply);
        }
        if (req?.action === 'probe') return reply(probe);
        if (req?.action === 'confirm') return reply(confirm);
        if (req?.action === 'rollback') return reply(rollback);
        return 'ok\n@@rc=0\n';
      },
      close() {},
    };
  };
  const progress = [];
  const ctx = {
    connect,
    chooseSni: async (_t, list) => (chooseNull ? null : list[0].domain),
    secrets: [],
    // Файл доверия: дописываем только новые строки, возвращаем добавленные.
    trustHost: async (host, keys) => {
      const lines = keys.map((k) => `${host} ${k}`).filter((l) => !trust.includes(l));
      log.push({ kind: 'trust', host, lines });
      trust.push(...lines);
      return lines;
    },
    untrustHost: async (lines) => {
      log.push({ kind: 'untrust', lines });
      for (const l of lines) trust.splice(trust.indexOf(l), 1);
    },
    testLogin: async (host, keyPath) => {
      log.push({ kind: 'login', host, keyPath });
      if (loginFail) throw new Error('Ключ сервера не совпал с записанным');
    },
  };
  return { log, ctx, progress, exitRules, exitGuards, trust, onProgress: (e) => progress.push(e) };
}

const plan = (over = {}) => ({
  server: { id: 'vpsr', name: 'Москва', host: OLD, keyPath: '/k/vpsr', exitHost: EXIT },
  exit: { id: 'vpsg', name: 'Амстердам', host: EXIT, keyPath: '/k/vpsg' },
  newHost: NEW,
  back: false,
  ...over,
});
const execs = (log, host) => log.filter((x) => x.kind === 'exec' && x.host === host);
const actions = (log) => execs(log, OLD).filter((x) => x.req?.action).map((x) => x.req.action);
const exitTouched = (log) => log.some((x) => x.host === EXIT);

test('смена IP: порядок шагов', () => {
  assert.deepEqual(buildChangeIpSteps(plan()).map((s) => s.id), [
    'connect', 'source-check', 'sni', 'exit-allow', 'xray', 'probe', 'host-keys', 'new-host-login', 'finish',
  ]);
});

test('смена IP: план с плохими адресами или без ключа выхода отклоняется до первого шага', () => {
  const bad = (fn) => () => { const p = plan(); fn(p); return buildChangeIpSteps(p); };
  assert.throws(bad((p) => { p.newHost = '1.2.3.4; reboot'; }), /IPv4/);
  assert.throws(bad((p) => { p.exit.host = 'ams.example.com'; }), /IPv4/);
  assert.throws(bad((p) => { p.server.host = 'vps.example.com'; }), /IPv4/);
  assert.throws(bad((p) => { delete p.exit.keyPath; }), /ключ/);
  assert.throws(bad((p) => { p.newHost = OLD; }), /основной адрес/);
  assert.doesNotThrow(bad(() => {}));
});

test('смена IP: успех — правило нового IP под таймером, apply с sourceIp и sni, результат', async () => {
  const w = world();
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.ok, true, r.error);
  // Все подключения — по ключу программы, без пароля.
  assert.ok(w.log.filter((x) => x.kind === 'connect').every((x) => x.auth === 'key'));
  assert.deepEqual(w.log.filter((x) => x.kind === 'connect').map((x) => [x.host, x.keyPath]), [[OLD, '/k/vpsr'], [EXIT, '/k/vpsg']]);
  assert.deepEqual(actions(w.log), ['addrs', 'plan', 'precheck-source', 'apply', 'probe', 'confirm']);
  const req = (a) => execs(w.log, OLD).find((x) => x.req?.action === a).req;
  assert.deepEqual(req('precheck-source'), { action: 'precheck-source', sourceIp: NEW, exitIp: EXIT, linkPort: 443 });
  assert.deepEqual(req('apply'), { action: 'apply', role: 'entry', exitIp: EXIT, sni: 'near.com', sourceIp: NEW });
  assert.deepEqual(req('probe'), { action: 'probe', role: 'entry', exitIp: EXIT, sourceIp: NEW });
  const sni = execs(w.log, OLD).find((x) => x.script.includes('# step:sni-probe') && x.req.subnetScan).req;
  assert.equal(sni.fromIp, NEW);
  assert.ok(!sni.candidates.includes('cur.example'), 'текущий SNI предлагается только при возврате');
  // Выход: проверка, правило с таймером, в конце таймер снят, правило осталось.
  const ex = execs(w.log, EXIT).map((x) => x.script.match(/# step:([\w-]+)/)[1]);
  assert.deepEqual(ex, ['exit-check', 'exit-allow', 'exit-release']);
  const allow = execs(w.log, EXIT)[1].script;
  assert.ok(allow.indexOf(`--unit=${guardOf(NEW)}`) < allow.indexOf(`\nufw ${ruleOf(NEW)}`), 'таймер до правила');
  assert.deepEqual([...w.exitRules], [ruleOf(NEW)]);
  assert.deepEqual([...w.exitGuards], [], 'своих таймеров не осталось');
  // confirm (мёртвая рука) — до снятия таймера на выходе.
  const iConfirm = w.log.findIndex((x) => x.req?.action === 'confirm');
  const iRelease = w.log.findIndex((x) => x.script?.includes('# step:exit-release'));
  assert.ok(iConfirm >= 0 && iConfirm < iRelease);
  assert.deepEqual(w.ctx.result, {
    newHost: NEW, sni: 'near.com',
    hostKeys: ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA', 'ecdsa-sha2-nistp256 AAAAE2VjZHNh'],
  });
  // Выход был закрыт новому адресу на source-check, и это не помешало: открылся после exit-allow.
  const iPre = w.log.findIndex((x) => x.req?.action === 'precheck-source');
  const iAllow = w.log.findIndex((x) => x.script?.includes('# step:exit-allow'));
  assert.ok(iPre < iAllow);
  // Доверие и проверочный вход по новому адресу — до confirm (точки невозврата), по ключу входа.
  assert.deepEqual(w.trust, [`${NEW} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA`, `${NEW} ecdsa-sha2-nistp256 AAAAE2VjZHNh`]);
  const iLogin = w.log.findIndex((x) => x.kind === 'login');
  assert.deepEqual(w.log[iLogin], { kind: 'login', host: NEW, keyPath: '/k/vpsr' });
  assert.ok(w.log.findIndex((x) => x.kind === 'trust') < iLogin && iLogin < iConfirm);
});

test('смена IP: повтор, когда всё уже настроено (apply без изменений) — confirm не вызывается', async () => {
  const w = world({ apply: { ok: true, changes: [], note: '@E:already_configured' }, rules: [ruleOf(NEW)] });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.ok, true, r.error);
  assert.deepEqual(actions(w.log), ['addrs', 'plan', 'precheck-source', 'apply', 'probe']);
  assert.equal(w.ctx.result.newHost, NEW);
});

test('смена IP: вход по новому адресу не прошёл — откат Xray, правила на выходе и строк доверия', async () => {
  const w = world({ loginFail: true, trusted: ['198.51.100.99 ssh-ed25519 AAAAOTHER'] });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'new-host-login');
  assert.match(r.error, /203\.0\.113\.50.*не совпал.*отменён/);
  assert.ok(actions(w.log).includes('rollback'));
  assert.ok(!actions(w.log).includes('confirm'));
  assert.deepEqual([...w.exitRules], []);
  assert.deepEqual([...w.exitGuards], []);
  // Убраны только строки этого запуска, чужая осталась.
  assert.deepEqual(w.trust, ['198.51.100.99 ssh-ed25519 AAAAOTHER']);
  assert.equal(w.ctx.result, undefined);
});

test('смена IP: адреса нет на сервере — падает source-check, на выход не ходили', async () => {
  const w = world({ addrs: [OLD] });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'source-check');
  assert.match(r.error, new RegExp(`${NEW.replace(/\./g, '\\.')}.*хостер`));
  assert.ok(!exitTouched(w.log));
  assert.deepEqual(actions(w.log), ['addrs']);
});

test('смена IP: с нового адреса нет интернета — отказ на source-check, до изменений', async () => {
  const noNet = world({ internet: false });
  const r = await runSteps(buildChangeIpSteps(plan()), noNet.ctx, noNet.onProgress);
  assert.equal(r.failedStep, 'source-check');
  assert.match(r.error, /нет выхода в интернет/);
  assert.ok(!actions(noNet.log).includes('apply'));
  assert.ok(!exitTouched(noNet.log));
});

test('смена IP: выход не открылся даже после правила — apply отказал, понятный текст, правило убрано', async () => {
  const w = world({ exitBlocked: true });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'xray');
  assert.match(r.error, /С адреса 203\.0\.113\.50 выход 198\.51\.100\.20:443 не открывается/);
  // apply отказал до своего бэкапа: rollback не нужен, правило нового адреса снято.
  assert.ok(!actions(w.log).includes('rollback'));
  assert.deepEqual([...w.exitRules], []);
  assert.deepEqual([...w.exitGuards], []);
});

test('смена IP: отказ в выборе SNI — на выход не ходили, apply не вызывался', async () => {
  const w = world({ chooseNull: true });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'sni');
  assert.match(r.error, /SNI не выбран/);
  assert.ok(!exitTouched(w.log));
  assert.ok(!actions(w.log).includes('apply'));
});

test('смена IP: probe не прошёл — rollback Xray, правило нового IP удалено', async () => {
  const w = world({ probe: failProbe });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'probe');
  assert.match(r.error, /inbound-8443\/near\.com/);
  assert.ok(actions(w.log).includes('rollback'));
  assert.ok(!actions(w.log).includes('confirm'));
  assert.deepEqual([...w.exitRules], []);
  assert.deepEqual([...w.exitGuards], []);
  assert.equal(w.ctx.result, undefined);
});

test('смена IP: звено идёт не с нового адреса — chip.notFromNewIp и откат', async () => {
  const w = world({ probe: notFromSource });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'probe');
  assert.match(r.error, new RegExp(`не с нового адреса ${NEW.replace(/\./g, '\\.')}`));
  assert.ok(actions(w.log).includes('rollback'));
  assert.deepEqual([...w.exitRules], []);
});

test('смена IP: соединение через звено не открылось (holdFailed) — не notFromNewIp', async () => {
  const held = { ok: false, probes: [
    { inbound: 'inbound-443', sni: 'near.com', http: '204', exitIp: EXIT, ok: false, fromSource: false, holdFailed: true },
  ] };
  const w = world({ probe: held });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'probe');
  assert.match(r.error, /Путь через выход не работает: inbound-443\/near\.com \(http 204\)/);
  assert.ok(actions(w.log).includes('rollback'));
});

test('смена IP: путь мёртв (http 000) при fromSource:false — обычная ошибка проверки, не notFromNewIp', async () => {
  const dead = { ok: false, probes: [
    { inbound: 'inbound-443', sni: 'near.com', http: '000', exitIp: '', ok: false, fromSource: false },
  ] };
  const w = world({ probe: dead });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'probe');
  assert.match(r.error, /Путь через выход не работает: inbound-443\/near\.com \(http 000\)/);
  assert.ok(!/не с нового адреса/.test(r.error));
});

test('смена IP: apply без JSON-ответа, таймер мёртвой руки активен — rollback вызывается', async () => {
  const w = world({ apply: 'Traceback (most recent call last)\n@@rc=1\n', tuneGuard: true });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'xray');
  assert.ok(execs(w.log, OLD).some((x) => x.script.includes('# step:tune-guard')));
  assert.ok(actions(w.log).includes('rollback'));
  // Xray откатан до того, как у входа отняли правило на выходе (обратный порядок).
  const iRollback = w.log.findIndex((x) => x.req?.action === 'rollback');
  const iUndo = w.log.findIndex((x) => x.script?.includes('# step:exit-undo'));
  assert.ok(iRollback >= 0 && iRollback < iUndo);
  assert.deepEqual([...w.exitRules], []);
});

test('смена IP: apply без JSON-ответа (rc 0), таймер не активен — rollback не вызывается', async () => {
  const w = world({ apply: 'обрыв\n@@rc=0\n', tuneGuard: false });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'xray');
  assert.ok(execs(w.log, OLD).some((x) => x.script.includes('# step:tune-guard')));
  assert.ok(!actions(w.log).includes('rollback'));
  assert.deepEqual([...w.exitRules], []);
});

test('смена IP: постоянное правило нового IP (без таймера) не удаляется при откате', async () => {
  const w = world({ rules: [ruleOf(NEW)], probe: failProbe });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'probe');
  assert.deepEqual(execs(w.log, EXIT).map((x) => x.script.match(/# step:([\w-]+)/)[1]), ['exit-check']);
  assert.deepEqual([...w.exitRules], [ruleOf(NEW)]);
});

test('смена IP: apply отказал — rollback не вызывается (чужой бэкап не возвращаем), правило убрано', async () => {
  const w = world({ apply: { ok: false, error: '@E:xray_test_failed|bad' } });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'xray');
  assert.match(r.error, /@E:xray_test_failed/);
  assert.ok(!actions(w.log).includes('rollback'));
  assert.ok(!execs(w.log, OLD).some((x) => x.script.includes('# step:tune-guard')), 'ответ был — таймер не проверяем');
  assert.deepEqual([...w.exitRules], []);
});

test('смена IP: rollback не удался — откат сообщает undo-failed', async () => {
  const w = world({ probe: failProbe, rollback: { ok: false, error: '@E:no_backup_record' } });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'probe');
  const u = w.progress.find((e) => e.id === 'xray' && e.state === 'undo-failed');
  assert.ok(u, 'undo-failed по шагу xray');
  assert.match(u.detail, /no_backup_record/);
  // Остальной откат всё равно прошёл.
  assert.deepEqual([...w.exitRules], []);
});

test('смена IP: confirm не прошёл — finish падает и всё откатывается', async () => {
  const w = world({ confirm: { ok: false, error: '@E:guard_stop_failed' } });
  const r = await runSteps(buildChangeIpSteps(plan()), w.ctx, w.onProgress);
  assert.equal(r.failedStep, 'finish');
  assert.ok(actions(w.log).includes('rollback'));
  assert.deepEqual([...w.exitRules], []);
  assert.deepEqual([...w.exitGuards], []);
  assert.equal(w.ctx.result, undefined);
});

test('смена IP: возврат на старый IP — правило покидаемого адреса удаляется, правило старого не трогается', async () => {
  // Сервер сейчас на NEW (переехал), возвращаемся на OLD. Оба правила на выходе постоянные.
  const p = plan({ server: { id: 'vpsr', name: 'Москва', host: NEW, keyPath: '/k/vpsr', exitHost: EXIT }, newHost: OLD, back: true });
  const w = world({ rules: [ruleOf(OLD), ruleOf(NEW)] });
  const r = await runSteps(buildChangeIpSteps(p), w.ctx, w.onProgress);
  assert.equal(r.ok, true, r.error);
  assert.deepEqual([...w.exitRules], [ruleOf(OLD)]);
  const ex = execs(w.log, EXIT).map((x) => x.script.match(/# step:([\w-]+)/)[1]);
  assert.deepEqual(ex, ['exit-check', 'exit-delete', 'exit-delete-rule'], 'правило старого IP не добавлялось и не снималось');
  const del = execs(w.log, EXIT).find((x) => x.script.includes('# step:exit-delete-rule')).script;
  assert.ok(del.includes(`ufw delete ${ruleOf(NEW)}`));
  // Текущий SNI предлагается кандидатом при возврате.
  const sni = execs(w.log, NEW).find((x) => x.script.includes('# step:sni-probe') && x.req.subnetScan).req;
  assert.equal(sni.candidates[0], 'cur.example');
  assert.equal(sni.fromIp, OLD);
  assert.equal(w.ctx.result.newHost, OLD);
});

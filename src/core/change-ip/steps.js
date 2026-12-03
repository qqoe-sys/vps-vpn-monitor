'use strict';
// Шаги мастера «Сменить IP входа»: тот же сервер, те же клиенты, но исходящий адрес Xray
// (sendThrough) и SNI переезжают на новый IP, который хостер уже прописал на интерфейсе.
//
// План: { server: <запись входа>, exit: <запись выхода, с keyPath>, newHost: '<новый IPv4>', back: bool }
//   back = true — «Вернуться на старый IP»: newHost здесь — прежний адрес из ipMove.oldHost,
//   а покидаемый адрес (server.host) в конце теряет своё правило на выходе.
//
// Все изменения Xray делает server/cascade-tune.py: бэкап, xray -test, «мёртвая рука» на 10 минут,
// откат при падении. На ВЫХОДЕ — только правило UFW для нового адреса (общий шаг exit-access)
// и, при возврате, удаление правила покидаемого адреса.
//
// После успеха: ctx.result = { newHost, sni, hostKeys: ['<тип> <base64>', ...] }.
// Доверие ключу для нового IP и проверочный вход — шаг new-host-login (через ctx.trustHost,
// ctx.untrustHost, ctx.testLogin от IPC). Запись в конфиг программы делает уже вызывающий код (IPC).

const i18n = require('../../i18n');
const fs = require('node:fs');
const path = require('node:path');
const P = require('../provision/steps');
const { isIpv4 } = require('../provision/validate');
const { rankSni, DEFAULT_SNI_CANDIDATES } = require('../provision/sni');
const { exitAllowStep, releaseExitGuard, deleteExitRule } = require('../exit-access');

const SERVER_ROOT = path.join(__dirname, '../../../server');
const readScript = (rel) => fs.readFileSync(path.join(SERVER_ROOT, rel), 'utf8');

// Сколько ждать ответа cascade-tune (мс). apply перезапускает Xray и ждёт стабильности,
// probe проверяет каждый вход × каждое имя SNI (в переходный период имён два) — это долго.
// apply в худшем случае (openssl, проверка адреса, xray -test, два перезапуска с проверкой стабильности)
// идёт около 5 минут; ждём 8 — дольше худшего случая, но меньше «мёртвой руки» (10 минут).
const TIMEOUTS = { apply: 480000, probe: 300000 };
// Таймер «мёртвой руки» cascade-tune.py (TIMER в скрипте). apply не запускается, пока он активен,
// поэтому активный таймер после нашего apply значит: его взвёл ЭТОТ запуск и последний бэкап — наш.
const TUNE_GUARD = 'vpsmon-tune-rollback';
const DEFAULT_TIMEOUT = 60000;

// Адреса попадают в команды shell и в сравнение IP: проверяем ДО первого шага.
function checkPlan(plan) {
  if (!isIpv4(plan?.server?.host)) throw new Error(i18n.t('cfg.oldIpv4'));
  if (!isIpv4(plan?.newHost)) throw new Error(i18n.t('repl.newIpv4'));
  if (!isIpv4(plan?.exit?.host)) throw new Error(i18n.t('repl.exitIpv4'));
  if (!plan.exit.keyPath) throw new Error(i18n.t('repl.exitNoKey'));
  if (plan.newHost === plan.server.host) throw new Error(i18n.t('cfg.sameIp'));
}

// Последняя строка вывода — JSON от Python-скрипта.
function lastJson(text, what) {
  const line = String(text).trim().split('\n').pop();
  try {
    return JSON.parse(line);
  } catch {
    throw new Error(i18n.t('repl.badReply', { what }));
  }
}

function closeQuietly(t) {
  try { t.transport?.close(); } catch { /* уже закрыто */ }
  t.transport = null;
}

// Один запуск cascade-tune.py с запросом req. Скрипт всегда печатает JSON последней строкой;
// если он всё же завершился с ошибкой — достаём его JSON из текста ошибки.
// Маркер `# step:tune-<действие>` нужен только для журнала и тестов.
async function tune(t, req, what) {
  const code = `# step:tune-${req.action}\n${readScript('cascade-tune.py')}`;
  const timeout = TIMEOUTS[req.action] || DEFAULT_TIMEOUT;
  try {
    return lastJson(await P.py(t, code, [P.b64(JSON.stringify(req))], timeout), what);
  } catch (err) {
    const inner = (() => { try { return JSON.parse(err.message.trim().split('\n').pop()); } catch { return null; } })();
    if (inner && typeof inner === 'object') return inner;
    throw err;
  }
}

// Ответ без ok — ошибка. Коды '@E:…' переводит окно (translateServer), здесь их не трогаем.
function must(res, what) {
  if (!res?.ok) throw new Error(res?.error || i18n.t('repl.badReply', { what }));
  return res;
}

function buildChangeIpSteps(plan) {
  checkPlan(plan);
  const { newHost, back } = plan;
  // Копии записей: в них живут соединения, а конфиг программы не должен их получить.
  const t = { ...plan.server, transport: null };
  const exit = { ...plan.exit, transport: null };
  const leaving = plan.server.host; // адрес, с которого уходим

  // Для команд на выходе: живое соединение или новое по ключу программы.
  const onExit = async (ctx) => {
    if (!exit.transport) exit.transport = await ctx.connect(exit, { keyPath: exit.keyPath });
    return exit;
  };
  // То же для входа: при откате старое соединение могло оборваться (Xray перезапускался).
  const onEntry = async (ctx) => {
    if (!t.transport) t.transport = await ctx.connect(t, { keyPath: t.keyPath });
    return t;
  };

  return [
    {
      id: 'connect',
      title: i18n.t('step.connectKey'),
      run: async (ctx) => {
        // ctx.secrets не заполняем: пароля нет, а cascade-tune.py и sni-probe.py не печатают
        // ни UUID, ни ключей — секретам неоткуда попасть в ошибки этого мастера.
        // Пароля нет: сервер уже наш, заходим ключом программы по текущему адресу.
        await onEntry(ctx);
      },
      undo: async () => {
        closeQuietly(t);
        closeQuietly(exit);
      },
    },
    {
      // Всё только читаем: адрес на интерфейсе, порт звена и интернет с нового адреса.
      // Выход с нового адреса здесь НЕ проверяем: UFW выхода пустит новый адрес только после
      // шага exit-allow. Эту проверку делает сам apply (precheck_source после правила на выходе).
      id: 'source-check',
      title: i18n.t('step.sourceCheck'),
      run: async (ctx) => {
        const what = i18n.t('step.sourceCheck');
        const a = must(await tune(t, { action: 'addrs' }, what), what);
        if (!Array.isArray(a.addrs) || !a.addrs.includes(newHost)) {
          throw new Error(i18n.t('chip.notOnServer', { ip: newHost }));
        }
        // Порт звена — из outbound входа, который смотрит на выход (describe → now.link.port).
        const p = must(await tune(t, { action: 'plan', role: 'entry', exitIp: exit.host }, what), what);
        const link = p.now?.link;
        // Строка вместо объекта — это код ошибки (например, нет outbound к этому выходу).
        if (typeof link === 'string') throw new Error(link);
        if (!Number.isInteger(link?.port)) throw new Error(i18n.t('repl.linkRead'));
        ctx.linkPort = link.port;
        // Текущее первое имя SNI — пригодится как кандидат при возврате на старый IP.
        ctx.currentSni = p.now.inbounds?.[0]?.serverNames?.[0] || null;
        const pre = await tune(t, { action: 'precheck-source', sourceIp: newHost, exitIp: exit.host, linkPort: link.port }, what);
        if (pre?.error) throw new Error(pre.error);
        // pre.exit здесь почти всегда false (правила на выходе ещё нет) — не смотрим на него.
        if (!pre?.internet) throw new Error(i18n.t('chip.noInternetFromNew', { ip: newHost }));
      },
    },
    {
      // Подбор SNI по соседям НОВОГО адреса (fromIp), выбор — в окне мастера.
      id: 'sni',
      title: i18n.t('step.sni'),
      run: async (ctx) => {
        const probeScript = P.readServerFile('sni-probe.py');
        // При возврате текущее имя — тоже кандидат: его можно оставить, а не подбирать заново.
        const candidates = back && ctx.currentSni && !DEFAULT_SNI_CANDIDATES.includes(ctx.currentSni)
          ? [ctx.currentSni, ...DEFAULT_SNI_CANDIDATES]
          : DEFAULT_SNI_CANDIDATES;
        const request = P.b64(JSON.stringify({ candidates, subnetScan: true, fromIp: newHost }));
        const list = rankSni(lastJson(await P.py(t, probeScript, [request], 180000), i18n.t('step.sni')));
        // В окне показываем новый адрес: соседи подобраны именно для него.
        const picked = await ctx.chooseSni({ ...t, host: newHost }, list);
        if (!picked) throw new Error(i18n.t('prov.sniNotPicked'));
        // Домен могли ввести вручную — проверяем теми же критериями.
        const recheck = P.b64(JSON.stringify({ candidates: [picked], subnetScan: false, fromIp: newHost }));
        if (!rankSni(lastJson(await P.py(t, probeScript, [recheck], 60000), i18n.t('step.sni'))).length) {
          throw new Error(i18n.t('prov.sniBad', { domain: picked }));
        }
        ctx.sni = picked;
      },
    },
    // Правило на выходе для нового адреса под защитным таймером. При возврате правило старого адреса
    // постоянное (осталось с прошлого переезда): шаг увидит его без таймера и не тронет.
    exitAllowStep({ host: newHost, getPort: (ctx) => ctx.linkPort, onExit }),
    {
      id: 'xray',
      title: i18n.t('step.config'),
      // undoOnFail: если ответа от apply нет (оборвалась связь, истекло ожидание), новый конфиг мог
      // успеть заработать. Тогда undo сам решает по таймеру мёртвой руки, откатывать ли (см. ниже).
      undoOnFail: true,
      // ctx.xrayState: 'applied' — apply изменил конфиг; 'unknown' — ответа нет, исход неизвестен;
      // пусто — менять нечего (скрипт отказал сам и уже всё вернул, или изменений не было).
      run: async (ctx) => {
        let res;
        try {
          res = await tune(t, {
            action: 'apply', role: 'entry', exitIp: exit.host, sni: ctx.sni, sourceIp: newHost,
          }, i18n.t('step.config'));
        } catch (err) {
          ctx.xrayState = 'unknown';
          throw err;
        }
        // Ответ есть: при ok:false скрипт отказал ДО записи своего бэкапа или уже вернул конфиг сам.
        // rollback тогда вернул бы бэкап ПРЕДЫДУЩЕЙ настройки — поэтому состояние не ставим.
        // Выход не открылся с нового адреса даже после правила на выходе — понятный текст с адресом выхода.
        if (!res?.ok && String(res?.error || '').startsWith('@E:source_no_exit')) {
          throw new Error(i18n.t('chip.noExitFromNew', { ip: newHost, exit: `${exit.host}:${ctx.linkPort}` }));
        }
        must(res, i18n.t('step.config'));
        // Нет изменений — нет и бэкапа этого запуска: откатывать нечего.
        ctx.xrayState = Array.isArray(res.changes) && res.changes.length > 0 ? 'applied' : undefined;
      },
      undo: async (ctx) => {
        if (!ctx.xrayState) return;
        // Команда на входе; если соединение оборвалось — переподключаемся и повторяем один раз.
        const onServer = async (fn) => {
          try {
            return await fn(await onEntry(ctx));
          } catch {
            closeQuietly(t);
            return fn(await onEntry(ctx));
          }
        };
        if (ctx.xrayState === 'unknown') {
          // Таймер активен — apply этого запуска успел взвести его (а значит, и записать свой бэкап).
          // Таймер не активен — apply до него не дошёл: конфиг прежний, откатывать нечего.
          const out = await onServer((x) => P.sh(x, `# step:tune-guard
systemctl is-active ${TUNE_GUARD}.timer || true`));
          if (out.trim() !== 'active') {
            ctx.xrayState = undefined;
            return;
          }
        }
        const res = await onServer((x) => tune(x, { action: 'rollback' }, i18n.t('step.config')));
        // Не вышло — ошибка уйдёт в отчёт (undo-failed); последняя страховка — мёртвая рука на сервере.
        must(res, i18n.t('step.config'));
        ctx.xrayState = undefined;
      },
    },
    {
      id: 'probe',
      title: i18n.t('step.probe'),
      run: async () => {
        const res = await tune(t, { action: 'probe', role: 'entry', exitIp: exit.host, sourceIp: newHost }, i18n.t('step.probe'));
        if (res.ok) return;
        const failed = (res.probes || []).filter((p) => !p.ok);
        // Путь работает (http 204), но звено ушло не с нового адреса — переезд не удался.
        // Если путь мёртв, fromSource ничего не говорит: показываем обычную ошибку проверки.
        // holdFailed — соединение через звено не открылось вовсе: адрес звена неизвестен, это не «чужой адрес».
        if (failed.some((p) => p.fromSource === false && p.http === '204' && !p.holdFailed)) throw new Error(i18n.t('chip.notFromNewIp', { ip: newHost }));
        // Только тег inbound и SNI: ни UUID, ни ключей в сообщении нет.
        const list = failed.map((p) => `${p.inbound}/${p.sni} (http ${p.http || '-'})`);
        throw new Error(i18n.t('repl.probeFailed', { list: list.join(', ') || res.error || i18n.t('repl.noChecks') }));
      },
    },
    {
      // Публичные ключи хоста по уже доверенному соединению: программа доверит их и для нового IP.
      id: 'host-keys',
      title: i18n.t('step.hostKeys'),
      run: async (ctx) => {
        const out = await P.sh(t, `# step:host-keys
for f in /etc/ssh/ssh_host_*_key.pub; do [ -r "$f" ] && cat "$f"; done; true`);
        // Строка файла: «<тип> <base64> <комментарий>»; комментарий (root@host) не нужен.
        const keys = out.split('\n')
          .map((l) => l.trim().split(/\s+/))
          .filter(([type, key]) => /^(ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+)$/.test(type || '')
            && /^[A-Za-z0-9+/]+={0,2}$/.test(key || ''))
          .map(([type, key]) => `${type} ${key}`);
        if (!keys.length) throw new Error(i18n.t('chip.noHostKeys'));
        ctx.hostKeys = keys;
      },
    },
    {
      // Доверие ключам хоста для нового адреса и проверочный вход по нему — ДО точки невозврата
      // (finish снимает мёртвую руку и делает правило на выходе постоянным). Не вышло — откатываем всё.
      // ctx.trustHost(host, keys) дописывает строки в файл доверия программы и возвращает ровно
      // добавленные; ctx.untrustHost(lines) убирает только их; ctx.testLogin(host, keyPath) входит
      // по ключу программы БЕЗ вопроса о ключе хоста (чужой ключ — отказ).
      id: 'new-host-login',
      title: i18n.t('step.newHostLogin'),
      undoOnFail: true, // строки доверия могли записаться до неудачного входа
      run: async (ctx) => {
        ctx.trustAdded = await ctx.trustHost(newHost, ctx.hostKeys);
        try {
          await ctx.testLogin(newHost, t.keyPath);
        } catch (err) {
          throw new Error(i18n.t('chip.newLoginFailed', { ip: newHost, err: err.message }));
        }
      },
      undo: async (ctx) => {
        if (!ctx.trustAdded?.length) return;
        await ctx.untrustHost(ctx.trustAdded);
        ctx.trustAdded = [];
      },
    },
    {
      id: 'finish',
      title: i18n.t('step.finish'),
      run: async (ctx) => {
        // 1. Останавливаем мёртвую руку: без этого через 10 минут конфиг вернулся бы сам.
        //    Только если apply этого запуска что-то изменил: без изменений (повтор мастера)
        //    таймер не взводился, и останавливать нечего.
        if (ctx.xrayState === 'applied') {
          must(await tune(t, { action: 'confirm' }, i18n.t('step.finish')), i18n.t('step.finish'));
        }
        // 2. Снимаем таймер своего правила на выходе и проверяем, что правило на месте.
        if (ctx.exitRules?.[newHost]) await releaseExitGuard(P.sh, await onExit(ctx), newHost, ctx.linkPort);
        // 3. Возврат: покидаемый адрес был открыт на выходе нашим переездом — закрываем,
        //    чтобы выход не остался открыт адресу, который хостер может отдать другому.
        if (back) await deleteExitRule(P.sh, await onExit(ctx), leaving, ctx.linkPort);
        ctx.result = { newHost, sni: ctx.sni, hostKeys: ctx.hostKeys };
        closeQuietly(t);
        closeQuietly(exit);
      },
    },
  ];
}

// tune и must нужны и «Завершить переезд» (IPC): тот же запуск cascade-tune.py и та же обработка ответа.
module.exports = { buildChangeIpSteps, tune, must };

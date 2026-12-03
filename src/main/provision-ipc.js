'use strict';
// Мастер настройки серверов и удаление настроек: связь интерфейса с шагами установки.

const i18n = require('../i18n');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { dialog, ipcMain } = require('electron');
const { utils } = require('ssh2');
const { connect } = require('./ssh-transport');
const { runSteps } = require('../core/provision/runner');
const { runDetached } = require('../core/provision/remote-run');
const P = require('../core/provision/steps');
const { buildSteps, closeAll, py, b64 } = P;
const { validatePlan, serverIdFor, isIpv4 } = require('../core/provision/validate');
const { buildChangeIpSteps, tune, must } = require('../core/change-ip/steps');
const { deleteExitRule } = require('../core/exit-access');
const { trustLinesFor, withoutTrustLines } = require('../core/host-trust');
const { buildReplaceSteps, makeReplacePlan } = require('../core/replace/steps');
const { pickClients } = require('../core/replace/source');
const { loadInventoryCache } = require('../core/subs-publish');
const { withPanelUsage } = require('../core/limits');
const { assertCanDropAppKey } = require('../core/server-actions');
const { readKeys, linksFor } = require('../core/xray-keys');
const {
  addServers, removeServer, markReplaced, exitAccessDeleteCommand, clearReplacedBy, undoReplace, canCloseExitAccess,
  canChangeIp, applyIpMove, finishIpMove, exitRuleHostsOnRemove,
} = require('../core/app-config');

const REMOVE_SCRIPT = path.join(__dirname, '../../server/provision/remove.py');
const EXIT_LINK_SCRIPT = path.join(__dirname, '../../server/replace/exit-link.py');
const LIVE_INVENTORY_MS = 20000; // сколько ждём ответа старого входа, потом берём снимок

async function runRemove(connectFn, server, flags) {
  const keyRemoved = flags.includes('app-key');
  const { text, assumed } = await runDetached(connectFn, server, fs.readFileSync(REMOVE_SCRIPT, 'utf8'), flags, { keyRemoved });
  if (!assumed && !text.includes('"removed"')) throw new Error(i18n.t('ipc.removeFailed'));
}

function registerProvisionIpc(app) {
  const { send, win, getConfig, setConfig, addMonitor, dropMonitor, userData, withQr, withInventory, confirmChange, subs } = app;
  const cacheFile = path.join(userData, 'inventory-cache.json');
  // Файл доверия ключам серверов программы — тот же, что main.js передаёт в configureTrust.
  const trustFile = path.join(userData, 'known_hosts');
  let running = false;
  let pendingSni = null;

  const askHostKey = (host) => async (fp) => {
    const { response } = await dialog.showMessageBox(win(), {
      type: 'question',
      buttons: [i18n.t('main.cancel'), i18n.t('ipc.trust')],
      defaultId: 0, // по Enter — «Отмена»: незнакомому ключу доверяют только осознанным нажатием
      cancelId: 0,
      title: i18n.t('setup.newServer'),
      message: i18n.t('ipc.connectQ', { host }),
      detail: i18n.t('ipc.fingerprint', { fp }),
    });
    return response === 1;
  };

  const keyAuth = (server) => connect({ host: server.host, user: 'root', keyPath: server.keyPath });

  async function keysFor(servers) {
    const result = [];
    for (const server of servers.filter((s) => s.statsPort)) {
      const transport = await keyAuth(server);
      try {
        const inv = await readKeys(transport);
        for (const k of inv.keys) {
          result.push({ server: server.name, name: k.name, links: await withQr(linksFor(server, inv, k.name)) });
        }
      } finally {
        transport.close();
      }
    }
    return result;
  }

  ipcMain.on('provision:sni', (_e, domain) => {
    pendingSni?.(typeof domain === 'string' && /^[a-zA-Z0-9.-]{1,253}$/.test(domain) ? domain : null);
    pendingSni = null;
  });

  // Окружение шагов мастера: общее у настройки серверов и замены входа.
  // secrets — пароли, которые runner вычищает из ошибок и прогресса.
  function makeCtx(secrets) {
    return {
      connect: (t, auth) => connect(
        { host: t.host, user: 'root', keyPath: auth.keyPath },
        { password: auth.password, onHostKey: askHostKey(t.host) },
      ),
      makeKey: () => {
        const k = utils.generateKeyPairSync('ed25519', { comment: 'vpsmon' });
        return { private: k.private, public: k.public.trim() };
      },
      saveKey: (id, priv) => {
        const dir = path.join(userData, 'keys');
        fs.mkdirSync(dir, { recursive: true });
        const file = path.join(dir, `${id}_ed25519`);
        fs.writeFileSync(file, priv, { mode: 0o600 });
        return file;
      },
      chooseSni: (t, list) => new Promise((resolve) => {
        pendingSni = resolve;
        send('provision:choose-sni', { host: t.host, list });
      }),
      uuid: () => crypto.randomUUID(),
      randomHex: (bytes) => crypto.randomBytes(bytes).toString('hex'),
      secrets,
      deleteKey: (id) => fs.rmSync(path.join(userData, 'keys', `${id}_ed25519`), { force: true }),
    };
  }

  const progress = (e) => send('provision:progress', e);

  ipcMain.handle('provision:start', async (_e, plan) => {
    if (running) throw new Error(i18n.t('ipc.running'));
    validatePlan(plan);
    for (const t of plan.targets) t.id = serverIdFor(t.host);
    addServers(getConfig(), plan.targets); // заранее отказывает, если сервер уже добавлен

    running = true;
    const ctx = makeCtx(plan.targets.map((t) => t.password));

    try {
      const result = await runSteps(buildSteps(plan), ctx, progress);
      if (!result.ok) return result;
      setConfig(addServers(getConfig(), ctx.result.servers));
      ctx.result.servers.forEach(addMonitor);
      return { ok: true, keys: await keysFor(ctx.result.servers) };
    } finally {
      closeAll(plan);
      for (const t of plan.targets) t.password = null;
      running = false;
    }
  });

  // Живой список клиентов со старого входа; null, если он не ответил за LIVE_INVENTORY_MS.
  async function liveInventory(old) {
    if (old.noAccess) return null;
    let timer;
    const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve(null), LIVE_INVENTORY_MS); });
    try {
      return await Promise.race([withInventory(old).catch(() => null), timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  // Замена входа: новый VPS получает тех же клиентов и подключается к тому же выходу.
  ipcMain.handle('provision:replace', async (_e, oldId, form) => {
    if (running) throw new Error(i18n.t('ipc.running'));
    const old = findServer(oldId);
    const target = { host: form?.host, password: form?.password, name: String(form?.name ?? '').trim(), limit: form?.limit };
    // Форма проверяется теми же правилами, что в мастере. Порты здесь не задаются (их берём
    // со старого входа), поэтому для проверки подставлены роль выхода и порт 443.
    validatePlan({ targets: [{ ...target, role: 'exit', ports: { exit: 443 } }] });
    target.id = serverIdFor(target.host);
    // Всухую: отказ для выхода, уже заменённого входа или адреса, который уже есть в программе.
    markReplaced(getConfig(), oldId, { id: target.id, host: target.host });
    const exit = getConfig().servers.find((s) => s.host === old.exitHost);
    if (!exit) throw new Error(i18n.t('ipc.exitNotFound', { host: old.exitHost }));

    running = true;
    try {
      const picked = pickClients({ live: await liveInventory(old), cache: loadInventoryCache(cacheFile, old.id) });
      if (picked.stale && !(await confirmChange(
        i18n.t('ipc.staleQ'),
        i18n.t('ipc.staleDetail', { when: new Date(picked.savedAt).toLocaleString(i18n.locale()) }),
        i18n.t('ipc.replaceTitle'),
      ))) return { cancelled: true };
      const plan = makeReplacePlan({ target, old, exit, picked, cleanIncomplete: form?.cleanIncomplete });

      const ctx = makeCtx([target.password]);
      const result = await runSteps(buildReplaceSteps(plan), ctx, progress);
      if (!result.ok) return result;
      const server = ctx.result.server;
      setConfig(markReplaced(getConfig(), oldId, server));
      addMonitor(server);
      // Старый вход остаётся в списке: перезапускаем его монитор, чтобы страница увидела replacedBy.
      dropMonitor(oldId);
      addMonitor(findServer(oldId));
      // Подписки переключаем, только если они вели на заменённый вход.
      let subsResult = null;
      if (subs.currentEntry() === oldId) {
        try {
          subsResult = await subs.switchEntry(server.id);
        } catch (err) {
          subsResult = { published: false, error: true, message: i18n.t('ipc.subsNotSwitched', { err: err.message }) };
        }
      }
      return { ok: true, keys: await keysFor([server]), subs: subsResult };
    } finally {
      target.password = null;
      if (form) form.password = null;
      running = false;
    }
  });

  const findServer = (id) => {
    const server = getConfig().servers.find((s) => s.id === id);
    if (!server) throw new Error(i18n.t('main.unknownServer'));
    return server;
  };

  // Пока мастер работает, он держит записи серверов: менять список под ним нельзя.
  const assertIdle = () => {
    if (running) throw new Error(i18n.t('ipc.busyWizard'));
  };

  // Сервер id убран из программы: снимаем пометку «заменён» со старых входов, которые на него
  // указывали, и перезапускаем их мониторы, чтобы страница это увидела.
  function dropFromConfig(id) {
    const affected = getConfig().servers.filter((s) => s.replacedBy === id).map((s) => s.id);
    setConfig(clearReplacedBy(removeServer(getConfig(), id), id));
    for (const oldId of affected) {
      dropMonitor(oldId);
      addMonitor(findServer(oldId));
    }
  }

  async function confirm(message, detail) {
    const { response } = await dialog.showMessageBox(win(), {
      type: 'warning', buttons: [i18n.t('main.cancel'), i18n.t('ipc.yesDelete')], defaultId: 0, cancelId: 0, title: i18n.t('ipc.deleteTitle'), message, detail,
    });
    return response === 1;
  }

  async function saveConfigBackup(server, transport) {
    const out = await transport.exec('cat "$(systemctl show xray -p ExecStart --value | grep -oE \'/[^ ;]*config.json\' | head -1)"', 15000);
    const { canceled, filePath } = await dialog.showSaveDialog(win(), { title: i18n.t('ipc.backupTitle'), defaultPath: `xray-${server.id}.json` });
    if (!canceled && filePath) fs.writeFileSync(filePath, out, { mode: 0o600 });
  }

  // Удалить на выходе правила входа программы (мастер замены, смена IP): какие адреса — решает
  // exitRuleHostsOnRemove. Вход уже очищен, поэтому сбой здесь не ошибка удаления:
  // возвращаем текст для человека, иначе null.
  async function dropMoveExitRules(server, hosts) {
    const exit = getConfig().servers.find((s) => s.host === server.exitHost && !s.exitHost);
    const x = { transport: null };
    try {
      if (!exit?.keyPath) throw new Error(i18n.t('ipc.exitNoAccess'));
      x.transport = await keyAuth(exit);
      const port = await exitLinkPort(x.transport, server.host);
      for (const h of hosts) await deleteExitRule(P.sh, x, h, port);
      return null;
    } catch (err) {
      return i18n.t('ipc.removeExitFailed', { hosts: hosts.join(', '), err: err.message });
    } finally {
      x.transport?.close();
    }
  }

  ipcMain.handle('server:remove-settings', async (_e, id, typedName, wantBackup) => {
    assertIdle();
    const server = findServer(id);
    if (typedName !== server.name) throw new Error(i18n.t('ipc.nameMismatch'));
    if (server.managed) assertCanDropAppKey(app.getState(id));
    const related = getConfig().servers.find((s) => s.exitHost === server.host || server.exitHost === s.host);
    const scope = server.managed
      ? i18n.t('ipc.removeManaged')
      : i18n.t('ipc.removeManual');
    const cascadeNote = server.managed && related ? `\n\n${i18n.t('ipc.cascadeBreaks', { name: related.name })}` : '';
    if (!(await confirm(i18n.t('ipc.removeQ'), `${server.name}. ${scope}${cascadeNote}`))) return { cancelled: true };
    if (wantBackup && server.managed) {
      const transport = await keyAuth(server);
      try {
        await saveConfigBackup(server, transport);
      } finally {
        transport.close();
      }
    }
    await runRemove(keyAuth, server, server.managed ? '--drop-app-key' : '');
    // Вход переезжал (смена IP, в том числе уже завершённая): правила на выходе для адресов после
    // переезда поставил мастер смены IP, в манифест выхода они не попали — убираем их сами.
    // Адреса выбираем до dropFromConfig: потом записи сервера уже не будет.
    const exitHosts = exitRuleHostsOnRemove(getConfig(), server);
    const exitNote = exitHosts.length ? await dropMoveExitRules(server, exitHosts) : null;
    if (server.managed) {
      dropMonitor(id);
      dropFromConfig(id);
    }
    return { removed: true, managed: Boolean(server.managed), ...(exitNote ? { exitNote } : {}) };
  });

  ipcMain.handle('server:remove-app-key', async (_e, id) => {
    const server = findServer(id);
    if (!server.managed) throw new Error(i18n.t('ipc.manualKey'));
    assertCanDropAppKey(app.getState(id));
    if (!(await confirm(i18n.t('ipc.removeKeyQ'), `${server.name}. ${i18n.t('ipc.removeKeyDetail')}`))) return { cancelled: true };
    await runRemove(keyAuth, server, '--only-app-key');
    dropMonitor(id);
    const updated = { ...server, noAccess: true };
    setConfig({ ...getConfig(), servers: getConfig().servers.map((s) => (s.id === id ? updated : s)) });
    addMonitor(updated);
    return { done: true };
  });

  // Запасной выход: сервер недоступен, но запись в программе больше не нужна. На сервер не ходит.
  ipcMain.handle('server:forget', async (_e, id) => {
    assertIdle();
    const server = findServer(id);
    // Заменённый вход тоже можно убрать: его клиенты уже на новом входе.
    if (!server.managed && !server.replacedBy) throw new Error(i18n.t('ipc.cannotForget'));
    if (!(await confirm(i18n.t('ipc.forgetQ', { name: server.name }), i18n.t('ipc.forgetDetail')))) return { cancelled: true };
    dropMonitor(id);
    dropFromConfig(id);
    return { done: true };
  });

  // Порт звена читаем с выхода (null, если не прочитался — проверка порта дальше даст понятную ошибку).
  // Скрипт печатает и UUID звена, но из этой функции он не выходит.
  async function exitLinkPort(transport, entryHost) {
    const out = await py({ transport }, fs.readFileSync(EXIT_LINK_SCRIPT, 'utf8'), [b64(JSON.stringify({ entryHost }))], 60000);
    try { return JSON.parse(out.trim().split('\n').pop()).port; } catch { return null; }
  }

  // Заменённый вход больше не нужен выходу: убираем правило UFW, которое пускало его на звено.
  ipcMain.handle('server:close-exit-access', async (_e, id) => {
    const old = findServer(id);
    // Нельзя, пока подписки ведут на старый вход или новый вход в них не опубликован.
    const subsState = subs.state();
    const allowed = canCloseExitAccess({ server: old, subsEntry: subsState.entry, subsPending: subsState.pending, subsInUse: subsState.inUse });
    if (!allowed.ok) throw new Error(allowed.reason);
    const exit = getConfig().servers.find((s) => s.host === old.exitHost);
    if (!exit?.keyPath) throw new Error(i18n.t('ipc.exitNoAccess'));
    exitAccessDeleteCommand(old.host, 1); // адрес проверяем ещё до окна подтверждения
    if (!(await confirmChange(
      i18n.t('ipc.closeQ', { old: old.name, exit: exit.name }),
      i18n.t('ipc.closeDetail', { host: old.host }),
      i18n.t('ipc.replaceTitle'),
    ))) return { cancelled: true };
    const transport = await keyAuth(exit);
    try {
      const port = await exitLinkPort(transport, old.host);
      const command = exitAccessDeleteCommand(old.host, port);
      // Так правило выглядит в `ufw show added`: удаляем, только если оно есть.
      const rule = command.replace(/^ufw delete /, 'ufw ');
      const res = await transport.exec(`if ufw show added | grep -qxF '${rule}'; then ${command} >/dev/null 2>&1 && echo '@@removed'; else echo '@@absent'; fi`, 30000);
      if (res.includes('@@absent')) return { done: true, message: i18n.t('ipc.ruleAbsent') };
      if (!res.includes('@@removed')) throw new Error(i18n.t('ipc.ruleRemoveFailed'));
      return { done: true, message: i18n.t('ipc.ruleRemoved') };
    } finally {
      transport.close();
    }
  });

  // «Отменить замену»: старый вход снова действующий. Новый вход остаётся в списке обычным входом
  // (его можно потом удалить «Удалить настройки» или убрать из программы). На серверы не ходит.
  ipcMain.handle('server:undo-replace', async (_e, oldId) => {
    assertIdle();
    const old = findServer(oldId);
    const { newId } = undoReplace(getConfig(), oldId); // всухую: отказ, если вход не заменён
    const newName = getConfig().servers.find((s) => s.id === newId)?.name ?? newId;
    const subsOnNew = subs.currentEntry() === newId;
    if (!(await confirmChange(
      i18n.t('ipc.undoQ', { name: old.name }),
      `${i18n.t('ipc.undoDetail', { old: old.name, new: newName })}${subsOnNew ? ` ${i18n.t('ipc.undoSubs')}` : ''}`,
      i18n.t('ipc.replaceTitle'),
    ))) return { cancelled: true };
    setConfig(undoReplace(getConfig(), oldId).config); // заново от текущего конфига: он мог измениться, пока ждали ответа
    dropMonitor(oldId);
    addMonitor(findServer(oldId));
    let subsResult = null;
    if (subs.currentEntry() === newId) {
      try {
        subsResult = await subs.switchEntry(oldId);
      } catch (err) {
        subsResult = { published: false, error: true, message: i18n.t('ipc.subsNotSwitched', { err: err.message }) };
      }
    }
    return { done: true, subs: subsResult };
  });

  // ---------- Смена IP входа ----------

  // Адреса для мастера «Сменить IP входа». Только чтение, но не во время другого мастера:
  // тот держит записи серверов и может как раз менять этот вход.
  ipcMain.handle('server:local-ips', async (_e, id) => {
    assertIdle();
    const server = findServer(id);
    if (!server.exitHost) throw new Error(i18n.t('cfg.notEntry', { name: server.name }));
    // В переходном режиме переехать можно только обратно: на сервер не ходим.
    if (server.ipMove) return { addrs: [server.ipMove.oldHost], back: server.ipMove.oldHost };
    const entry = { transport: await keyAuth(server) };
    try {
      const what = i18n.t('step.sourceCheck');
      const res = must(await tune(entry, { action: 'addrs' }, what), what);
      // Служебные адреса (127/8, частные, link-local) скрипт уже убрал; убираем текущий адрес.
      const addrs = (Array.isArray(res.addrs) ? res.addrs : []).filter((a) => isIpv4(a) && a !== server.host);
      return { addrs, back: null };
    } finally {
      entry.transport.close();
    }
  });

  // Для шага new-host-login мастера смены IP: дописать доверие ключам хоста для нового адреса.
  // Возвращает ровно добавленные строки — откат уберёт только их.
  function trustHost(newHost, hostKeys) {
    const existing = fs.existsSync(trustFile) ? fs.readFileSync(trustFile, 'utf8') : '';
    const lines = trustLinesFor(newHost, hostKeys, existing);
    if (lines.length) {
      fs.mkdirSync(path.dirname(trustFile), { recursive: true });
      // Если файл не заканчивается переводом строки, первая наша строка склеилась бы с последней.
      const lead = existing && !existing.endsWith('\n') ? '\n' : '';
      fs.appendFileSync(trustFile, `${lead}${lines.join('\n')}\n`);
    }
    return lines;
  }

  function untrustHost(lines) {
    if (!lines?.length || !fs.existsSync(trustFile)) return;
    fs.writeFileSync(trustFile, withoutTrustLines(fs.readFileSync(trustFile, 'utf8'), lines));
  }

  // Проверочный вход по новому адресу БЕЗ вопроса о ключе: если ключ не совпал, connect откажет
  // (onHostKey не передаём).
  async function testLogin(host, keyPath) {
    const transport = await connect({ host, user: 'root', keyPath });
    try {
      await transport.exec('true', 15000);
    } finally {
      transport.close();
    }
  }

  // Мастер «Сменить IP входа»: сервер тот же, Xray выходит с нового адреса, SNI — по соседям нового адреса.
  ipcMain.handle('provision:change-ip', async (_e, id, newHost) => {
    if (running) throw new Error(i18n.t('ipc.running'));
    const server = findServer(id);
    const { back } = canChangeIp(getConfig(), id, newHost); // отказы — до первого шага
    const exit = getConfig().servers.find((s) => s.host === server.exitHost && !s.exitHost);
    if (!exit) throw new Error(i18n.t('ipc.exitNotFound', { host: server.exitHost }));
    if (!exit.keyPath) throw new Error(i18n.t('ipc.exitNoAccess'));

    running = true;
    try {
      // Пароля нет: всё по ключу программы, вычищать из сообщений нечего.
      const ctx = { ...makeCtx([]), trustHost, untrustHost, testLogin };
      // Доверие и проверочный вход по новому адресу — шаг мастера (new-host-login), до точки невозврата.
      const result = await runSteps(buildChangeIpSteps({ server, exit, newHost, back }), ctx, progress);
      if (!result.ok) return result;
      const { sni } = ctx.result;
      // На сервере переезд уже сделан. Если запись в программе не удалась — она продолжает работать
      // со старым адресом (он остаётся на сервере), а повтор мастера найдёт настройки на месте.
      let next;
      try {
        // Заново от текущего конфига: пока шёл мастер, он мог измениться (например, другой сервер занял адрес).
        next = applyIpMove(getConfig(), id, { newHost, sni, at: new Date().toISOString() });
      } catch (err) {
        return { ok: false, error: i18n.t('ipc.configNotUpdated', { ip: newHost, err: err.message }) };
      }
      setConfig(next);
      // Монитор держит старый адрес: перезапускаем с новой записью.
      dropMonitor(id);
      addMonitor(findServer(id));
      // В ссылках подписки адрес и SNI новые: перепубликуем, если подписка ведёт на этот вход.
      // Отказ или сбой публикации переезд не отменяет.
      let subsResult = null;
      if (subs.currentEntry() === id) {
        try {
          subsResult = await subs.republish();
        } catch (err) {
          subsResult = { published: false, error: true, message: i18n.t('ipc.subsNotRepublished', { err: err.message }) };
        }
      }
      return { ok: true, subs: subsResult };
    } finally {
      running = false;
    }
  });

  // «Завершить переезд»: старое имя SNI убираем (клиенты на старых ключах перестанут подключаться),
  // на выходе закрываем доступ старому адресу. Сам адрес с интерфейса сервера убирает только хостер.
  ipcMain.handle('server:finish-ip-move', async (_e, id) => {
    if (running) throw new Error(i18n.t('ipc.running'));
    const server = findServer(id);
    if (!server.ipMove) throw new Error(i18n.t('cfg.noIpMove'));
    const oldHost = server.ipMove.oldHost;
    // Правило на выходе для старого адреса не трогаем, если этот адрес теперь у другого сервера программы.
    const sharedOld = getConfig().servers.some((s) => s.id !== id && s.host === oldHost);
    const exit = getConfig().servers.find((s) => s.host === server.exitHost && !s.exitHost);
    if (!sharedOld && !exit?.keyPath) throw new Error(i18n.t('ipc.exitNoAccess'));

    running = true;
    try {
      const entry = { transport: await keyAuth(server) };
      let port;
      try {
        const what = i18n.t('step.finish');
        // Сколько клиентов сейчас на старом адресе — человек должен увидеть это до подтверждения.
        const { count } = must(await tune(entry, { action: 'conns', ip: oldHost }, what), what);
        // Порт звена (для правила на выходе) — из outbound входа, который смотрит на выход.
        const p = must(await tune(entry, { action: 'plan', role: 'entry', exitIp: server.exitHost }, what), what);
        const link = p.now?.link;
        if (typeof link === 'string') throw new Error(link); // код ошибки скрипта
        if (!Number.isInteger(link?.port)) throw new Error(i18n.t('repl.linkRead'));
        port = link.port;
        const exitNote = sharedOld ? '' : ` ${i18n.t('ipc.finishMoveExit', { old: oldHost })}`;
        const detail = `${i18n.t('ipc.finishMoveDetail', { old: oldHost, n: Number(count) || 0 })}${exitNote}`;
        if (!(await confirmChange(i18n.t('ipc.finishMoveQ', { name: server.name }), detail, i18n.t('ipc.changeIpTitle')))) {
          return { cancelled: true };
        }
        // Те же защиты, что у мастера: бэкап, xray -test, мёртвая рука, проверка стабильности.
        const res = must(await tune(entry, { action: 'apply', role: 'entry', exitIp: server.exitHost, dropOld: true }, what), what);
        if (Array.isArray(res.changes) && res.changes.length) {
          // Путь через выход должен работать и с одним именем; иначе возвращаем бэкап этого запуска.
          // Проверка не прошла (или не ответила): возвращаем бэкап этого запуска и сообщаем причину.
          // Если и откат не вышел — говорим обе причины: конфиг вернёт мёртвая рука в течение 10 минут.
          const failWith = async (err) => {
            try {
              must(await tune(entry, { action: 'rollback' }, what), what);
            } catch (rb) {
              return new Error(i18n.t('ipc.finishRollbackFailed', { err, rb: rb.message }));
            }
            return new Error(i18n.t('ipc.finishProbeFailed', { err }));
          };
          let pr;
          try {
            pr = await tune(entry, { action: 'probe', role: 'entry', exitIp: server.exitHost, sourceIp: server.host }, what);
          } catch (err) {
            throw await failWith(err.message); // связь, тайм-аут
          }
          if (!pr?.ok) {
            const failed = (pr?.probes || []).filter((x) => !x.ok).map((x) => `${x.inbound}/${x.sni} (http ${x.http || '-'})`);
            throw await failWith(failed.join(', ') || pr?.error || i18n.t('repl.noChecks'));
          }
          must(await tune(entry, { action: 'confirm' }, what), what);
        }
        // Изменений нет — имя уже одно (например, повтор после сбоя на выходе): сразу к выходу.
      } finally {
        entry.transport.close();
      }

      let message;
      if (sharedOld) {
        message = i18n.t('ipc.finishRuleKept', { old: oldHost });
      } else {
        // Xray уже изменён. Если выход не ответил — ipMove не снимаем: повтор кнопки дойдёт до конца.
        const x = { transport: null };
        try {
          x.transport = await keyAuth(exit);
          const state = await deleteExitRule(P.sh, x, oldHost, port);
          message = i18n.t(state === 'removed' ? 'ipc.finishRuleRemoved' : 'ipc.finishRuleAbsent', { old: oldHost });
        } catch (err) {
          throw new Error(i18n.t('ipc.finishExitFailed', { old: oldHost, err: err.message }));
        } finally {
          x.transport?.close();
        }
      }
      setConfig(finishIpMove(getConfig(), id));
      dropMonitor(id);
      addMonitor(findServer(id));
      return { done: true, message: `${i18n.t('ipc.finishMoveDone')} ${message}` };
    } finally {
      running = false;
    }
  });

  ipcMain.handle('server:reconnect', async (_e, id, password) => {
    const server = findServer(id);
    if (typeof password !== 'string' || !password) throw new Error(i18n.t('ipc.enterPass'));
    const parsed = utils.parseKey(fs.readFileSync(server.keyPath));
    const line = `${parsed.type} ${parsed.getPublicSSH().toString('base64')} vpsmon`;
    const transport = await connect({ host: server.host, user: 'root' }, { password, onHostKey: askHostKey(server.host) });
    try {
      const script = Buffer.from(`touch /root/.ssh/authorized_keys
[ -z "$(tail -c1 /root/.ssh/authorized_keys)" ] || echo >> /root/.ssh/authorized_keys
grep -qxF '${line}' /root/.ssh/authorized_keys || echo '${line}' >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
`).toString('base64');
      const out = await transport.exec(`echo ${script} | base64 -d | bash 2>&1; echo "@@rc=$?"`, 20000);
      if (!/@@rc=0\s*$/.test(out)) throw new Error(i18n.t('ipc.keyRestoreFailed'));
    } finally {
      transport.close();
    }
    dropMonitor(id);
    const { noAccess, ...updated } = server;
    void noAccess;
    setConfig({ ...getConfig(), servers: getConfig().servers.map((s) => (s.id === id ? updated : s)) });
    addMonitor(updated);
    return { done: true };
  });

  ipcMain.handle('limits:set', (_e, id, limit) => {
    if (!(limit?.tb > 0) || !Number.isInteger(limit.resetDay) || limit.resetDay < 1 || limit.resetDay > 31 || !['both', 'down', 'up'].includes(limit.mode)) {
      throw new Error(i18n.t('ipc.badLimit'));
    }
    const server = findServer(id);
    const core = { tb: limit.tb, resetDay: limit.resetDay, mode: limit.mode };
    // Цифра из панели необязательна: без неё остаётся прежняя поправка.
    const { adjustBytes, adjustPeriod } = server.limit ?? {};
    const next = Number.isFinite(limit.panelTb) && limit.panelTb >= 0
      ? withPanelUsage(core, app.getTrafficRecord(id), limit.panelTb)
      : { ...core, ...(adjustPeriod ? { adjustBytes, adjustPeriod } : {}) };
    const updated = { ...server, limit: next };
    setConfig({ ...getConfig(), servers: getConfig().servers.map((s) => (s.id === id ? updated : s)) });
    dropMonitor(id);
    addMonitor(updated);
    return { done: true };
  });
}

module.exports = { registerProvisionIpc };

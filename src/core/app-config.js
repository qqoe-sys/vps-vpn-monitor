'use strict';
// Список серверов хранится в данных приложения, чтобы его можно было менять из программы.
// При первом запуске он создаётся из config/servers.json.

const i18n = require('../i18n');
const fs = require('node:fs');
const path = require('node:path');
const { isIpv4 } = require('./provision/validate');

function saveServers(file, config) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(config, null, 2));
  fs.renameSync(tmp, file);
}

function loadServers(file, seedFile) {
  if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8'));
  const seed = JSON.parse(fs.readFileSync(seedFile, 'utf8'));
  saveServers(file, seed);
  return seed;
}

function addServers(config, servers) {
  for (const s of servers) {
    if (config.servers.some((x) => x.id === s.id || x.host === s.host)) {
      throw new Error(i18n.t('cfg.exists', { host: s.host }));
    }
  }
  return { ...config, servers: [...config.servers, ...servers] };
}

function removeServer(config, id) {
  return { ...config, servers: config.servers.filter((s) => s.id !== id) };
}

// Замена входа: новый вход добавляется, старый остаётся в списке с пометкой replacedBy.
// Отказ, если старого нет, это не вход (выход) или он уже заменён — мастер не стартует.
function markReplaced(config, oldId, newRecord) {
  const old = config.servers.find((s) => s.id === oldId);
  if (!old) throw new Error(i18n.t('main.unknownServer'));
  if (!old.exitHost) throw new Error(i18n.t('cfg.notEntry', { name: old.name }));
  if (old.replacedBy) throw new Error(i18n.t('cfg.alreadyReplaced', { name: old.name }));
  // В переходном режиме смены IP у входа два адреса и два правила на выходе: замена (и потом
  // «Закрыть доступ на выходе») знает только про host — сначала надо завершить переезд.
  if (old.ipMove) throw new Error(i18n.t('cfg.replaceFinishMoveFirst', { old: old.ipMove.oldHost }));
  const added = addServers(config, [newRecord]); // отказывает, если такой сервер уже есть
  return { ...added, servers: added.servers.map((s) => (s.id === oldId ? { ...s, replacedBy: newRecord.id } : s)) };
}

// Запись без пометки replacedBy (сам ключ убираем, а не ставим undefined: так чище в servers.json).
function withoutReplacedBy(server) {
  const { replacedBy, ...rest } = server;
  void replacedBy;
  return rest;
}

// Новый вход removedId убран из программы: со старого входа снимаем пометку «заменён»,
// иначе он навсегда остался бы заменённым на несуществующий сервер.
function clearReplacedBy(config, removedId) {
  return { ...config, servers: config.servers.map((s) => (s.replacedBy === removedId ? withoutReplacedBy(s) : s)) };
}

// «Отменить замену»: старый вход снова обычный вход, новый остаётся в списке как обычный вход.
// Возвращает новый конфиг и id нового входа (по нему main решает, переключать ли подписки обратно).
function undoReplace(config, oldId) {
  const old = config.servers.find((s) => s.id === oldId);
  if (!old) throw new Error(i18n.t('main.unknownServer'));
  if (!old.replacedBy) throw new Error(i18n.t('cfg.notReplaced', { name: old.name }));
  return {
    config: { ...config, servers: config.servers.map((s) => (s.id === oldId ? withoutReplacedBy(s) : s)) },
    newId: old.replacedBy,
  };
}

// Можно ли закрыть заменённому входу доступ на выходе. Пока подписки ведут на старый вход
// или их новый вход ещё не опубликован, у людей в Happ старый адрес — закрытие оставит их без VPN.
// subsInUse=false: сайт подписок не настроен (нет домена) — людям ссылки не раздаются,
// поэтому подписки закрытию доступа не мешают.
function canCloseExitAccess({ server, subsEntry, subsPending, subsInUse = true }) {
  if (!server?.replacedBy) return { ok: false, reason: i18n.t('cfg.closeOnlyReplaced') };
  if (!subsInUse) return { ok: true };
  if (subsEntry === server.id) {
    return { ok: false, reason: i18n.t('cfg.subsStillOld', { name: server.name }) };
  }
  if (subsPending) {
    return { ok: false, reason: i18n.t('cfg.subsPending') };
  }
  return { ok: true };
}

// Действующий вход для выхода: заменённые входы не считаются.
function activeEntryForExit(config, exitHost) {
  return config.servers.find((s) => s.exitHost === exitHost && !s.replacedBy);
}

// Команда для выхода, которая закрывает доступ старому входу. Адрес и порт попадают в shell,
// поэтому проверяются строго.
function exitAccessDeleteCommand(host, port) {
  if (!isIpv4(host)) throw new Error(i18n.t('cfg.oldIpv4'));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(i18n.t('cfg.badLinkPort'));
  return `ufw delete allow from ${host} to any port ${port} proto tcp`;
}

// Смена IP входа (переходный режим): старый IP остаётся рабочим, пока человек не нажмёт «Завершить переезд».
// Проверка до запуска мастера: нужен вход (не выход, не заменённый), корректный новый IPv4,
// не занятый другим сервером. В переходном режиме можно только вернуться на старый IP (back: true).
function canChangeIp(config, id, newHost) {
  const s = config.servers.find((x) => x.id === id);
  if (!s) throw new Error(i18n.t('main.unknownServer'));
  if (!s.exitHost) throw new Error(i18n.t('cfg.notEntry', { name: s.name }));
  if (s.replacedBy) throw new Error(i18n.t('cfg.alreadyReplaced', { name: s.name }));
  if (!isIpv4(newHost)) throw new Error(i18n.t('cfg.badIpv4', { host: newHost }));
  if (newHost === s.host) throw new Error(i18n.t('cfg.sameIp'));
  if (config.servers.some((x) => x.id !== id && x.host === newHost)) {
    throw new Error(i18n.t('cfg.ipTaken', { host: newHost }));
  }
  const oldHost = s.ipMove?.oldHost;
  if (oldHost && newHost !== oldHost) throw new Error(i18n.t('cfg.finishMoveFirst', { old: oldHost }));
  return { back: Boolean(oldHost) && oldHost === newHost };
}

// Запись успешного переезда: host = новый адрес, проверка связи с выходом идёт с него (bindSource).
// Возврат на старый IP закрывает переходный режим, иначе запоминаем старый адрес.
function applyIpMove(config, id, { newHost, sni, at }) {
  const { back } = canChangeIp(config, id, newHost);
  return {
    ...config,
    servers: config.servers.map((s) => {
      if (s.id !== id) return s;
      const { ipMove, ...rest } = s;
      const moved = { ...rest, host: newHost, bindSource: true };
      return back ? moved : { ...moved, ipMove: { oldHost: ipMove?.oldHost || s.host, at, sni } };
    }),
  };
}

// «Завершить переезд»: убираем ipMove (сам старый IP закрывается отдельным шагом).
function finishIpMove(config, id) {
  const s = config.servers.find((x) => x.id === id);
  if (!s) throw new Error(i18n.t('main.unknownServer'));
  if (!s.ipMove) throw new Error(i18n.t('cfg.noIpMove'));
  return {
    ...config,
    servers: config.servers.map((x) => {
      if (x.id !== id) return x;
      const { ipMove, ...rest } = x;
      void ipMove;
      return rest;
    }),
  };
}

// Какие правила на выходе убрать при «Удалить настройки» входа, который переезжал (смена IP).
// Правила для адресов после переезда ставил мастер смены IP, в манифест выхода они не попали,
// поэтому remove.py их не уберёт. bindSource остаётся и после «Завершить переезд» — по нему
// узнаём, что правило текущего адреса тоже наше. Старый адрес — пока идёт переезд.
// Адреса, которые есть у другого сервера программы, не трогаем. Ручной сервер — ничего:
// его Xray остаётся, и доступ на выходе ему по-прежнему нужен.
function exitRuleHostsOnRemove(config, server) {
  // Любой вход, настроенный программой: правило для него на выходе ставили мастера (замена, смена IP),
  // и в манифесте выхода его может не быть. Ручные серверы и выходы не трогаем.
  if (!server?.managed || !server.exitHost) return [];
  const hosts = [server.host, server.ipMove?.oldHost].filter(Boolean);
  return [...new Set(hosts)].filter((h) => !config.servers.some((s) => s.id !== server.id && s.host === h));
}

module.exports = {
  exitRuleHostsOnRemove,
  loadServers, saveServers, addServers, removeServer, markReplaced, activeEntryForExit, exitAccessDeleteCommand,
  clearReplacedBy, undoReplace, canCloseExitAccess,
  canChangeIp, applyIpMove, finishIpMove,
};

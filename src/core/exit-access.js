'use strict';
// Доступ нового входа на ВЫХОДЕ: одно правило UFW `allow from <IP входа> to any port <порт звена> proto tcp`
// под защитным таймером (systemd-run). Общий код мастеров «Заменить вход» и «Сменить IP входа».
// Выход не трогаем иначе: никакого ufw disable/reset, Xray выхода не перезапускаем.

const i18n = require('../i18n');
const P = require('./provision/steps');
const { isIpv4 } = require('./provision/validate');

const EXIT_GUARD_SECONDS = 600;

// Защитный таймер у каждого правила свой (IP + порт): таймер другого запуска мы никогда не остановим,
// а по живому таймеру узнаём «своё» правило, оставшееся от прошлой неудачной попытки.
const guardUnit = (ip, port) => `vpsmon-exit-guard-${ip.replace(/\./g, '-')}-${port}`;
const ruleText = (host, port) => `allow from ${host} to any port ${port} proto tcp`;

// Адрес и порт попадают в shell: проверяем строго до построения команды.
function checkArgs(host, port) {
  if (!isIpv4(host)) throw new Error(i18n.t('cfg.badIpv4', { host }));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(i18n.t('cfg.badLinkPort'));
}

function closeQuietly(t) {
  try { t.transport?.close(); } catch { /* уже закрыто */ }
  t.transport = null;
}

// Шаг «доступ на выходе». host — адрес входа, которому открываем порт. Флаг «правило наше»
// живёт в ctx.exitRules[host]: в мастере смены IP таких правил может быть два.
function exitAllowStep({ host, getPort, onExit, id = 'exit-allow' }) {
  checkArgs(host, 1);
  const mark = (ctx, v) => { ctx.exitRules = ctx.exitRules || {}; ctx.exitRules[host] = v; };
  return {
    id,
    title: i18n.t('step.exitAccess'),
    undoOnFail: true,
    run: async (ctx) => {
      const x = await onExit(ctx);
      const port = getPort(ctx);
      checkArgs(host, port);
      const r = ruleText(host, port);
      const g = guardUnit(host, port);
      // Только чтение: есть ли правило и взведён ли защитный таймер ИМЕННО этого правила.
      const out = await P.sh(x, `# step:exit-check
ufw show added
echo "@@guard=$(systemctl is-active ${g}.timer 2>/dev/null || true)"`);
      const lines = out.split('\n').map((l) => l.trim());
      if (lines.includes(`ufw ${r}`)) {
        // Правило с живым таймером — наше, от прошлой попытки, чей откат не дошёл: не добавляем
        // и не перевзводим, но finish снимет таймер, а откат уберёт правило.
        // Без таймера правило постоянное (чужое): не трогаем ни сейчас, ни при откате.
        if (lines.includes('@@guard=active')) mark(ctx, true);
        return;
      }
      // С этого момента правило может появиться: откат должен его убрать.
      mark(ctx, true);
      // Защитный таймер ставится ДО правила и удаляет только его (никогда не ufw disable).
      await P.sh(x, `# step:exit-allow
set -e
systemctl stop ${g}.timer 2>/dev/null || true
systemctl reset-failed ${g}.service ${g}.timer 2>/dev/null || true
systemd-run --on-active=${EXIT_GUARD_SECONDS} --unit=${g} /usr/sbin/ufw delete ${r}
ufw ${r}
`);
    },
    undo: async (ctx) => {
      if (!ctx.exitRules?.[host]) return;
      const port = getPort(ctx);
      checkArgs(host, port);
      const r = ruleText(host, port);
      const g = guardUnit(host, port);
      // Скрипт можно безопасно повторить: правило удаляется, только если оно есть.
      // Сначала правило, потом таймер: если связь оборвётся посередине, живой таймер
      // всё равно уберёт правило — постоянного правила без защиты не останется.
      // Не удалось удалить — выходим, не трогая таймер: он остаётся последней страховкой.
      const undo = `# step:exit-undo
if ufw show added | grep -qxF 'ufw ${r}'; then ufw delete ${r} || exit 1; fi
systemctl stop ${g}.timer 2>/dev/null || true
systemctl reset-failed ${g}.service ${g}.timer 2>/dev/null || true
`;
      let x;
      try {
        x = await onExit(ctx);
        await P.sh(x, undo);
      } catch {
        // Старое соединение могло оборваться — подключаемся заново по ключу и повторяем.
        if (x) closeQuietly(x);
        await P.sh(await onExit(ctx), undo);
      }
      ctx.exitRules[host] = false;
    },
  };
}

// Снять защитный таймер и убедиться, что правило на месте (таймер мог успеть сработать).
async function releaseExitGuard(sh, exit, host, port) {
  checkArgs(host, port);
  const r = ruleText(host, port);
  const g = guardUnit(host, port);
  return sh(exit, `# step:exit-release
systemctl stop ${g}.timer 2>/dev/null || true
systemctl reset-failed ${g}.service ${g}.timer 2>/dev/null || true
! systemctl is-active --quiet ${g}.timer || { echo '@E:guard_stop_failed'; exit 1; }
ufw show added | grep -qxF 'ufw ${r}' || { echo '@E:exit_rule_gone'; exit 1; }
`);
}

// Удалить правило входа на выходе, только если оно есть. Возвращает 'removed' | 'absent'.
async function deleteExitRule(sh, exit, host, port) {
  checkArgs(host, port);
  const r = ruleText(host, port);
  const out = await sh(exit, `# step:exit-delete
ufw show added`);
  const present = String(out).split('\n').map((l) => l.trim()).includes(`ufw ${r}`);
  if (!present) return 'absent';
  await sh(exit, `# step:exit-delete-rule
ufw delete ${r}`);
  return 'removed';
}

module.exports = { guardUnit, exitAllowStep, releaseExitGuard, deleteExitRule, EXIT_GUARD_SECONDS };

'use strict';
// Отпечаток ключа сервера и строка для файла доверенных серверов.

const crypto = require('node:crypto');
const i18n = require('../i18n');
const { isIpv4 } = require('./provision/validate');

function fingerprint(keyBlob) {
  return `SHA256:${crypto.createHash('sha256').update(keyBlob).digest('base64').replace(/=+$/, '')}`;
}

// В начале ключа SSH записан его тип: 4 байта длины, затем название.
function keyType(keyBlob) {
  return keyBlob.subarray(4, 4 + keyBlob.readUInt32BE(0)).toString();
}

function trustLine(host, keyBlob) {
  return `${host} ${keyType(keyBlob)} ${keyBlob.toString('base64')}`;
}

// Типы ключей хоста, которым программа готова доверять для нового адреса (ssh-dss и прочее — нет).
const TRUSTED_TYPE = /^(ssh-ed25519|ecdsa-sha2-[a-z0-9-]+|rsa-sha2-(256|512)|ssh-rsa)$/;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

// Строки «<адрес> <тип> <base64>», которые надо дописать в файл доверия после смены IP входа.
// hostKeys — ключи хоста в виде «<тип> <base64> [комментарий]», прочитанные по уже доверенному
// соединению. Чего уже есть в existingText (тот же адрес, тип и ключ) — не повторяем,
// мусор и неизвестные типы отбрасываем.
function trustLinesFor(newHost, hostKeys, existingText) {
  // Адрес уходит в файл доверия как есть: принимаем только IPv4, чтобы не записать лишнего.
  if (!isIpv4(newHost)) throw new Error(i18n.t('cfg.badIpv4', { host: newHost }));
  const seen = new Set(String(existingText || '').split(/\r?\n/)
    .map((l) => l.trim().split(/\s+/).slice(0, 3).join(' ')));
  const out = [];
  for (const raw of Array.isArray(hostKeys) ? hostKeys : []) {
    if (typeof raw !== 'string') continue;
    const [type, key] = raw.trim().split(/\s+/);
    if (!TRUSTED_TYPE.test(type || '') || !BASE64.test(key || '')) continue;
    const line = `${newHost} ${type} ${key}`;
    if (seen.has(line)) continue;
    seen.add(line);
    out.push(line);
  }
  return out;
}

// Текст файла доверия без строк lines (каждая убирается один раз — ровно те, что мы дописали).
// Остальные строки и их порядок не трогаем.
function withoutTrustLines(text, lines) {
  const left = new Map();
  for (const l of lines || []) left.set(l, (left.get(l) || 0) + 1);
  const kept = String(text || '').split('\n').filter((raw) => {
    const l = raw.trim(); // trim убирает и \r у строк Windows
    if (!left.get(l)) return true;
    left.set(l, left.get(l) - 1);
    return false;
  });
  return kept.join('\n');
}

module.exports = { fingerprint, trustLine, trustLinesFor, withoutTrustLines };

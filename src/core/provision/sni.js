'use strict';
// Выбор домена, под который будет маскироваться сервер.

const DEFAULT_SNI_CANDIDATES = [
  'www.amd.com', 'www.nvidia.com', 'www.mozilla.org', 'addons.mozilla.org',
  'www.samsung.com', 'www.asus.com', 'www.logitech.com', 'www.intel.com', 'www.oracle.com',
];

const MAX_RESULTS = 5;

function rankSni(results) {
  return results
    .filter((r) => r.tls13 && r.h2 && r.x25519 && !r.redirect)
    // Сначала настоящие соседи (A-запись в той же /24), внутри групп — по скорости.
    .sort((a, b) => (b.sameNet ? 1 : 0) - (a.sameNet ? 1 : 0) || a.ms - b.ms)
    .slice(0, MAX_RESULTS)
    .map(({ domain, ms, sameNet }) => ({ domain, ms, sameNet: !!sameNet }));
}

module.exports = { rankSni, DEFAULT_SNI_CANDIDATES };

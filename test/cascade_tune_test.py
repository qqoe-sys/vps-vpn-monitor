# Тесты преобразований конфига Xray для server/cascade-tune.py (Vision на звене + смена SNI входа).
# Запуск: python test/cascade_tune_test.py
import copy
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('tune', os.path.join(HERE, '..', 'server', 'cascade-tune.py'))
tune = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tune)

EXIT_IP = '198.51.100.20'
VISION = 'xtls-rprx-vision'


def reality(dest, names):
    return {'show': False, 'dest': dest, 'xver': 0, 'serverNames': names, 'privateKey': 'PRIV', 'shortIds': ['ab']}


def entry_cfg():
    return {
        'inbounds': [
            {'tag': 'api', 'protocol': 'dokodemo-door', 'port': 10085},
            {'tag': 'inbound-443', 'protocol': 'vless', 'port': 443,
             'settings': {'clients': [{'id': 'U1X', 'flow': '', 'email': 'user1-xhttp'}], 'decryption': 'none'},
             'streamSettings': {'network': 'xhttp', 'security': 'reality', 'realitySettings': reality('old-mask.example.com:443', ['old-mask.example.com']),
                                'xhttpSettings': {'mode': 'auto', 'path': '/'}}},
            {'tag': 'inbound-8443', 'protocol': 'vless', 'port': 8443,
             'settings': {'clients': [{'id': 'U1V', 'flow': VISION, 'email': 'user1-vision'}], 'decryption': 'none'},
             'streamSettings': {'network': 'tcp', 'security': 'reality', 'realitySettings': reality('old-mask.example.com:443', ['old-mask.example.com'])}},
        ],
        'outbounds': [
            {'tag': 'to-germany', 'protocol': 'vless',
             'settings': {'vnext': [{'address': EXIT_IP, 'port': 443, 'users': [{'id': 'L1', 'encryption': 'none', 'flow': ''}]}]},
             'streamSettings': {'network': 'tcp', 'security': 'reality',
                                'realitySettings': {'fingerprint': 'firefox', 'serverName': 'exit-mask.example.org', 'publicKey': 'PUB', 'shortId': 'cd'}}},
            {'tag': 'direct', 'protocol': 'freedom'},
        ],
    }


def exit_cfg():
    return {'inbounds': [{'tag': 'inbound-443', 'protocol': 'vless', 'port': 443,
                          'settings': {'clients': [{'id': 'L1', 'flow': ''}], 'decryption': 'none'},
                          'streamSettings': {'network': 'tcp', 'security': 'reality', 'realitySettings': reality('exit-mask.example.org:443', ['exit-mask.example.org'])}}],
            'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}]}


class TuneExit(unittest.TestCase):
    def test_sets_vision_on_link_clients(self):
        cfg, changes = tune.tune_exit(exit_cfg())
        self.assertEqual(cfg['inbounds'][0]['settings']['clients'][0]['flow'], VISION)
        self.assertTrue(changes)

    def test_idempotent(self):
        cfg, _ = tune.tune_exit(exit_cfg())
        _, changes = tune.tune_exit(cfg)
        self.assertEqual(changes, [])

    def test_does_not_touch_reality_or_ids(self):
        before = exit_cfg()
        cfg, _ = tune.tune_exit(copy.deepcopy(before))
        self.assertEqual(cfg['inbounds'][0]['streamSettings'], before['inbounds'][0]['streamSettings'])
        self.assertEqual(cfg['inbounds'][0]['settings']['clients'][0]['id'], 'L1')

    def test_refuses_non_tcp_inbound(self):
        cfg = exit_cfg()
        cfg['inbounds'][0]['streamSettings']['network'] = 'xhttp'
        with self.assertRaises(ValueError):
            tune.tune_exit(cfg)


class TuneEntry(unittest.TestCase):
    def test_link_gets_vision(self):
        cfg, _ = tune.tune_entry(entry_cfg(), EXIT_IP, 'mask.example.net')
        self.assertEqual(cfg['outbounds'][0]['settings']['vnext'][0]['users'][0]['flow'], VISION)

    def test_sni_new_first_old_kept(self):
        cfg, _ = tune.tune_entry(entry_cfg(), EXIT_IP, 'mask.example.net')
        for ib in cfg['inbounds'][1:]:
            r = ib['streamSettings']['realitySettings']
            self.assertEqual(r['dest'], 'mask.example.net:443')
            self.assertEqual(r['serverNames'], ['mask.example.net', 'old-mask.example.com'])

    def test_client_flows_unchanged(self):
        cfg, _ = tune.tune_entry(entry_cfg(), EXIT_IP, 'mask.example.net')
        self.assertEqual(cfg['inbounds'][1]['settings']['clients'][0]['flow'], '')
        self.assertEqual(cfg['inbounds'][2]['settings']['clients'][0]['flow'], VISION)

    def test_switch_to_backup_keeps_all_old_names(self):
        cfg, _ = tune.tune_entry(entry_cfg(), EXIT_IP, 'mask.example.net')
        cfg, _ = tune.tune_entry(cfg, EXIT_IP, 'backup.example.org')
        names = cfg['inbounds'][1]['streamSettings']['realitySettings']['serverNames']
        self.assertEqual(names, ['backup.example.org', 'mask.example.net', 'old-mask.example.com'])

    def test_no_link_outbound_is_error(self):
        with self.assertRaises(ValueError):
            tune.tune_entry(entry_cfg(), '1.2.3.4', 'mask.example.net')

    def test_bad_sni_is_error(self):
        for bad in ('bs 39.ru', 'x;rm', '', 'mask.example.net:443'):
            with self.assertRaises(ValueError):
                tune.tune_entry(entry_cfg(), EXIT_IP, bad)

    def test_drop_old_names(self):
        cfg, _ = tune.tune_entry(entry_cfg(), EXIT_IP, 'mask.example.net')
        cfg, changes = tune.drop_old_sni(cfg)
        self.assertTrue(changes)
        for ib in cfg['inbounds'][1:]:
            self.assertEqual(ib['streamSettings']['realitySettings']['serverNames'], ['mask.example.net'])


class ProbeClient(unittest.TestCase):
    def test_client_for_xhttp_inbound(self):
        c = tune.probe_client(entry_cfg(), 'inbound-443', 'mask.example.net', 'PUBKEY', 10899)
        out = c['outbounds'][0]
        user = out['settings']['vnext'][0]['users'][0]
        self.assertEqual(out['settings']['vnext'][0]['address'], '127.0.0.1')
        self.assertEqual(out['settings']['vnext'][0]['port'], 443)
        self.assertEqual(user['id'], 'U1X')
        self.assertNotIn('flow', user)
        s = out['streamSettings']
        self.assertEqual(s['network'], 'xhttp')
        self.assertEqual(s['xhttpSettings']['path'], '/')
        self.assertEqual(s['realitySettings']['serverName'], 'mask.example.net')
        self.assertEqual(s['realitySettings']['publicKey'], 'PUBKEY')
        self.assertEqual(s['realitySettings']['shortId'], 'ab')
        self.assertEqual(c['inbounds'][0]['listen'], '127.0.0.1')
        self.assertEqual(c['inbounds'][0]['port'], 10899)

    def test_client_for_vision_inbound(self):
        c = tune.probe_client(entry_cfg(), 'inbound-8443', 'old-mask.example.com', 'PUBKEY', 10899)
        user = c['outbounds'][0]['settings']['vnext'][0]['users'][0]
        self.assertEqual(user['flow'], VISION)
        self.assertEqual(c['outbounds'][0]['streamSettings']['network'], 'tcp')


class ParseTls(unittest.TestCase):
    FULL = ('Server Temp Key: X25519, 253 bits\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n'
            'ALPN protocol: h2\n')

    def test_full_output(self):
        self.assertEqual(tune.parse_tls(self.FULL), {'tls13': True, 'h2': True, 'x25519': True})

    def test_no_h2(self):
        self.assertFalse(tune.parse_tls(self.FULL.replace('ALPN protocol: h2', 'No ALPN negotiated'))['h2'])


class RunBinaryOutput(unittest.TestCase):
    def test_binary_bytes_do_not_crash(self):
        # openssl s_client печатает сырые байты HTTP/2 SETTINGS (например 0x80) после рукопожатия.
        import sys
        out = tune.run(sys.executable, '-c', 'import sys; sys.stdout.buffer.write(bytes([0x00, 0x80, 0xff]) + b"ALPN protocol: h2")')
        self.assertTrue(tune.parse_tls(out.stdout)['h2'])


class TempPath(unittest.TestCase):
    def test_keeps_json_extension(self):
        # Xray определяет формат по расширению: временный файл обязан кончаться на .json.
        self.assertEqual(tune.temp_config_path('/etc/xray/config.json'), '/etc/xray/config.tune-new.json')


class XrayStable(unittest.TestCase):
    @staticmethod
    def fake(states):
        # states: список (ActiveState, NRestarts) по одному на каждый опрос
        it = iter(states)

        def show():
            state, restarts = next(it)
            return {'ActiveState': state, 'NRestarts': str(restarts)}
        return show

    def test_crash_loop_is_not_healthy(self):
        # Сегодняшний случай: служба в цикле падений иногда бывает «active».
        states = [('activating', 1), ('active', 2), ('failed', 2), ('active', 3), ('active', 3), ('activating', 4)] * 4
        self.assertFalse(tune.xray_stable(self.fake(states), sleep=lambda _: None))

    def test_active_but_restarting_is_not_healthy(self):
        # Каждый опрос попадает в момент «active», но служба между опросами перезапускается.
        states = [('active', n) for n in range(30)]
        self.assertFalse(tune.xray_stable(self.fake(states), sleep=lambda _: None))

    def test_stable_service_is_healthy(self):
        states = [('activating', 0)] + [('active', 0)] * 10
        self.assertTrue(tune.xray_stable(self.fake(states), sleep=lambda _: None))

    def test_never_starts(self):
        self.assertFalse(tune.xray_stable(self.fake([('failed', 5)] * 30), sleep=lambda _: None))


class Describe(unittest.TestCase):
    def test_no_secrets(self):
        text = repr(tune.describe(entry_cfg(), EXIT_IP))
        for secret in ('U1X', 'U1V', 'L1', 'PRIV', 'PUB'):
            self.assertNotIn(secret, text)
        self.assertIn('old-mask.example.com', text)


class SourceAddress(unittest.TestCase):
    SRC = '203.0.113.7'

    def test_set_source_link_and_direct(self):
        cfg, changes = tune.set_source(entry_cfg(), self.SRC)
        by_tag = {o['tag']: o for o in cfg['outbounds']}
        self.assertEqual(by_tag['to-germany']['sendThrough'], self.SRC)
        self.assertEqual(by_tag['direct']['sendThrough'], self.SRC)
        self.assertEqual(len(changes), 2)

    def test_set_source_skips_blackhole_and_api(self):
        cfg = entry_cfg()
        cfg['outbounds'] += [{'tag': 'block', 'protocol': 'blackhole'}, {'tag': 'api', 'protocol': 'freedom'}]
        new, _ = tune.set_source(cfg, self.SRC)
        by_tag = {o['tag']: o for o in new['outbounds']}
        self.assertNotIn('sendThrough', by_tag['block'])
        self.assertNotIn('sendThrough', by_tag['api'])

    def test_set_source_no_direct(self):
        cfg = entry_cfg()
        cfg['outbounds'] = [o for o in cfg['outbounds'] if o['tag'] != 'direct']
        new, changes = tune.set_source(cfg, self.SRC)
        self.assertEqual(len(changes), 1)
        self.assertEqual(new['outbounds'][0]['sendThrough'], self.SRC)

    def test_set_source_idempotent(self):
        cfg, _ = tune.set_source(entry_cfg(), self.SRC)
        _, changes = tune.set_source(cfg, self.SRC)
        self.assertEqual(changes, [])

    def test_set_source_rejects_bad_ip(self):
        with self.assertRaises(ValueError):
            tune.set_source(entry_cfg(), 'evil; rm -rf /')

    def test_public_ipv4_filter(self):
        got = tune.public_ipv4(['127.0.0.1', '10.0.0.2', '192.0.2.35', '100.64.1.1', '192.0.2.101',
                                '172.16.5.1', '172.32.0.1', '192.168.1.5', '169.254.1.1'])
        self.assertEqual(got, ['192.0.2.35', '192.0.2.101', '172.32.0.1'])

    def test_apply_without_sni_keeps_names(self):
        cfg, changes = tune.entry_changes(entry_cfg(), EXIT_IP, None, self.SRC)
        self.assertTrue(all('sendThrough' in c for c in changes))
        self.assertEqual(cfg['inbounds'], entry_cfg()['inbounds'])
        self.assertEqual(cfg['outbounds'][0]['settings'], entry_cfg()['outbounds'][0]['settings'])

    def test_entry_changes_with_sni_and_source(self):
        cfg, changes = tune.entry_changes(entry_cfg(), EXIT_IP, 'new-mask.example.net', self.SRC)
        self.assertTrue(any('dest' in c for c in changes))
        self.assertTrue(any('sendThrough' in c for c in changes))

    def test_from_source(self):
        text = 'ESTAB 0 0 203.0.113.7:51234 198.51.100.20:443\n'
        self.assertTrue(tune.from_source(text, self.SRC))
        self.assertFalse(tune.from_source('ESTAB 0 0 192.0.2.101:51234 198.51.100.20:443\n', self.SRC))
        # без колонки состояния (ss с фильтром state) тоже
        self.assertTrue(tune.from_source('0 0 203.0.113.7:51234 198.51.100.20:443\n', self.SRC))
        self.assertFalse(tune.from_source('', self.SRC))

    def test_count_conns(self):
        text = ('0 0 192.0.2.101:443 1.2.3.4:5555\n'
                '0 0 192.0.2.101:8443 1.2.3.5:6666\n'
                '0 0 192.0.2.101:22 1.2.3.6:7777\n'
                '0 0 192.0.2.35:443 1.2.3.7:8888\n')
        self.assertEqual(tune.count_conns(text, '192.0.2.101', [443, 8443]), 2)

    def test_mapped_addresses(self):
        # Go слушает dual-stack: ss показывает IPv4 как [::ffff:a.b.c.d]
        text = ('ESTAB 0 0 [::ffff:192.0.2.101]:443 [::ffff:1.2.3.4]:5555\n'
                '0 0 [::ffff:192.0.2.101]:8443 [::ffff:1.2.3.5]:6666\n'
                '0 0 [::ffff:192.0.2.101]:22 [::ffff:1.2.3.6]:7777\n')
        self.assertEqual(tune.count_conns(text, '192.0.2.101', [443, 8443]), 2)
        self.assertTrue(tune.from_source('0 0 [::ffff:203.0.113.7]:51234 [::ffff:198.51.100.20]:443\n', self.SRC))

    def test_new_from_source(self):
        old = '0 0 192.0.2.101:40000 198.51.100.20:443\n'
        during = old + '0 0 203.0.113.7:51234 198.51.100.20:443\n'
        self.assertTrue(tune.new_from_source(old, during, self.SRC))
        # чужое старое соединение с нужного адреса — не наше
        old2 = '0 0 203.0.113.7:40000 198.51.100.20:443\n'
        self.assertFalse(tune.new_from_source(old2, old2, self.SRC))
        # новое соединение, но с другого адреса
        self.assertFalse(tune.new_from_source(old, old + '0 0 192.0.2.101:40001 198.51.100.20:443\n', self.SRC))

    def test_check_ip_and_port(self):
        for bad in (123, None, 'host.example', '1.2.3'):
            with self.assertRaises(ValueError):
                tune.check_ip(bad)
        tune.check_ip('203.0.113.7')
        for bad in (0, 65536, '443', True, None):
            with self.assertRaises(ValueError):
                tune.check_port(bad)
        tune.check_port(443)

    def test_describe_link_port(self):
        self.assertEqual(tune.describe(entry_cfg(), EXIT_IP)['link']['port'], 443)


class Proc:
    def __init__(self, rc):
        self.returncode, self.stdout, self.stderr = rc, '', ''


class Deadman(unittest.TestCase):
    def test_decision(self):
        # is-active: 0 — таймер ещё работает; 3 — inactive; 4 — юнит не найден
        self.assertFalse(tune.deadman_stopped(0))
        self.assertTrue(tune.deadman_stopped(3))
        self.assertTrue(tune.deadman_stopped(4))

    def run_with(self, stop_rc, active_rc):
        calls = []

        def fake(*cmd, **_kw):
            calls.append(cmd)
            if cmd[:2] == ('systemctl', 'stop'):
                return Proc(stop_rc)
            if cmd[:2] == ('systemctl', 'is-active'):
                return Proc(active_rc)
            return Proc(0)
        old = tune.run
        tune.run = fake
        try:
            tune.stop_deadman()
        finally:
            tune.run = old
        return calls

    def test_not_loaded_is_success(self):
        # Таймера нет (повтор без apply): stop даёт 5, но is-active 3 — снимать нечего, это успех.
        self.run_with(5, 3)

    def test_still_active_fails(self):
        with self.assertRaises(RuntimeError) as e:
            self.run_with(0, 0)
        self.assertIn('guard_stop_failed', str(e.exception))


class SocksReply(unittest.TestCase):
    def test_reply_codes(self):
        ok = bytes([5, 0, 0, 1, 1, 1, 1, 1, 0, 80])
        self.assertTrue(tune.socks_reply_ok(ok))
        # 5 — соединение отклонено, 4 — хост недоступен
        self.assertFalse(tune.socks_reply_ok(bytes([5, 5]) + ok[2:]))
        self.assertFalse(tune.socks_reply_ok(bytes([5, 4]) + ok[2:]))
        self.assertFalse(tune.socks_reply_ok(ok[:4]))  # короткий ответ (обрыв)
        self.assertFalse(tune.socks_reply_ok(b''))

    def test_hold_returns_none_when_nobody_listens(self):
        # Порт 1 на 127.0.0.1 никто не слушает: ошибка сокета ловится, трассировки нет.
        self.assertIsNone(tune.socks_hold(1, '192.0.2.1', 443))


if __name__ == '__main__':
    unittest.main()

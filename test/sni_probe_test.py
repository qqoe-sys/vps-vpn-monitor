# Тесты server/provision/sni-probe.py: чистые помощники (без сети).
# Запуск: python test/sni_probe_test.py
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('sniprobe', os.path.join(HERE, '..', 'server', 'provision', 'sni-probe.py'))
sniprobe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sniprobe)


class SameNet(unittest.TestCase):
    def test_same_24(self):
        self.assertIs(sniprobe.same_net('192.0.2.115', '192.0.2.35'), True)

    def test_other_net(self):
        self.assertIs(sniprobe.same_net('198.51.100.4', '192.0.2.35'), False)

    def test_close_but_other_24(self):
        # 192.0.0.0/24 — служебный блок IETF (RFC 6890): отличается от базы только третьим октетом
        self.assertIs(sniprobe.same_net('192.0.0.35', '192.0.2.35'), False)

    def test_empty_or_bad(self):
        self.assertIs(sniprobe.same_net(None, '192.0.2.35'), False)
        self.assertIs(sniprobe.same_net('192.0.2.1', None), False)
        self.assertIs(sniprobe.same_net('мусор', '192.0.2.35'), False)


class Hosts(unittest.TestCase):
    def test_subnet_hosts(self):
        h = sniprobe.subnet_hosts('192.0.2.35')
        self.assertEqual(len(h), 253)
        self.assertNotIn('192.0.2.35', h)
        self.assertEqual((h[0], h[-1]), ('192.0.2.1', '192.0.2.254'))
        self.assertIn('192.0.2.115', h)
        self.assertIn('192.0.2.130', h)

    def test_same_net_any(self):
        self.assertIs(sniprobe.same_net_any(['198.51.100.4', '192.0.2.7'], '192.0.2.35'), True)
        self.assertIs(sniprobe.same_net_any(['198.51.100.4'], '192.0.2.35'), False)
        self.assertIs(sniprobe.same_net_any([], '192.0.2.35'), False)
        self.assertIs(sniprobe.same_net_any(None, '192.0.2.35'), False)

    def test_valid_ipv4(self):
        for ok in ('192.0.2.35', '0.0.0.0', '255.255.255.255'):
            self.assertIs(sniprobe.valid_ipv4(ok), True)
        for bad in ('192.0.2.256', '192.0.2', '1.2.3.4.5', 'a.b.c.d', '', None, '192.0.2.35;ls', 5, '1.2.3.-4'):
            self.assertIs(sniprobe.valid_ipv4(bad), False)


class Scan(unittest.TestCase):
    def test_cert_phase_only_for_live_hosts(self):
        asked = []

        def cert(ip):
            asked.append(ip)
            return 'd' + ip.split('.')[-1] + '.example' if ip != '10.0.0.7' else None

        hosts = ['10.0.0.%d' % n for n in range(1, 11)]
        live = {'10.0.0.3', '10.0.0.7', '10.0.0.9'}
        got = sniprobe.scan(hosts, is_open=lambda ip: ip in live, get_cert=cert)
        self.assertEqual(sorted(asked), ['10.0.0.3', '10.0.0.7', '10.0.0.9'])
        self.assertEqual(sorted(got), ['d3.example', 'd9.example'])

    def test_nothing_live(self):
        self.assertEqual(sniprobe.scan(['10.0.0.1'], is_open=lambda ip: False, get_cert=lambda ip: 1 / 0), [])


if __name__ == '__main__':
    unittest.main()

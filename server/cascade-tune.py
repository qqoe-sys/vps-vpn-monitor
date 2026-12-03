#!/usr/bin/env python3
# Настройка каскада: Vision на звене вход -> выход и смена SNI (маскировки) входа.
# Запускается программой по SSH (проверка пути probe в мастере замены входа). Аргумент — base64 от JSON-запроса:
#   {"action": "plan|apply|probe|confirm|rollback|addrs|precheck-source|conns", "role": "entry|exit",
#    "exitIp": "198.51.100.20", "sni": "mask.example.net", "dropOld": false,
#    "sourceIp": "203.0.113.7"}   # sourceIp — исходящий адрес входа (sendThrough)
# Безопасность изменений:
#   * перед правкой — бэкап конфига и `xray run -test`;
#   * если Xray после перезапуска не поднялся — сразу возврат бэкапа;
#   * «мёртвая рука»: через DEADMAN секунд бэкап вернётся сам, если ПК не подтвердит (confirm).
# Секреты (UUID, ключи) скрипт не печатает.

import base64
import copy
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time

VISION = 'xtls-rprx-vision'
SNI_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$')
DEADMAN = 600  # 10 минут на проверку и подтверждение
TIMER = 'vpsmon-tune-rollback'
STATE_DIR = '/var/lib/vpsmon'
LAST_BACKUP = os.path.join(STATE_DIR, 'tune-last-backup')
PROBE_PORT = 10899


# ---------- чистые преобразования конфига (покрыты тестами) ----------

def reality_inbounds(cfg):
    return [i for i in cfg.get('inbounds', []) if i.get('protocol') == 'vless'
            and (i.get('streamSettings') or {}).get('security') == 'reality']


def tune_exit(cfg):
    """Выход: Vision для клиентов звена (входящий VLESS+Reality по TCP)."""
    cfg = copy.deepcopy(cfg)
    changes = []
    inbounds = reality_inbounds(cfg)
    if not inbounds:
        raise ValueError('@E:exit_no_reality')
    for ib in inbounds:
        if ib['streamSettings'].get('network', 'tcp') not in ('tcp', 'raw'):
            raise ValueError('@E:vision_needs_tcp|%s|%s' % (ib.get('tag'), ib['streamSettings'].get('network')))
        for c in ib['settings']['clients']:
            if c.get('flow') != VISION:
                c['flow'] = VISION
                changes.append('%s: client flow -> %s' % (ib.get('tag'), VISION))
    return cfg, changes


def link_outbound(cfg, exit_ip):
    for o in cfg.get('outbounds', []):
        vnext = (o.get('settings') or {}).get('vnext') or []
        if o.get('protocol') == 'vless' and vnext and vnext[0].get('address') == exit_ip:
            return o
    raise ValueError('@E:no_outbound_to_exit|%s' % exit_ip)


def check_sni(sni):
    if not isinstance(sni, str) or not SNI_RE.match(sni):
        raise ValueError('@E:bad_sni|%s' % sni)


def tune_entry(cfg, exit_ip, sni):
    """Вход: Vision на звене к выходу + новый SNI первым, прежние имена остаются (переходный период)."""
    check_sni(sni)
    cfg = copy.deepcopy(cfg)
    changes = []
    out = link_outbound(cfg, exit_ip)
    if out['streamSettings'].get('network', 'tcp') not in ('tcp', 'raw'):
        raise ValueError('@E:link_not_tcp')
    for u in out['settings']['vnext'][0]['users']:
        if u.get('flow') != VISION:
            u['flow'] = VISION
            changes.append('%s: link flow -> %s' % (out.get('tag'), VISION))
    for ib in reality_inbounds(cfg):
        r = ib['streamSettings']['realitySettings']
        dest_key = 'target' if 'target' in r and 'dest' not in r else 'dest'
        if r.get(dest_key) != sni + ':443':
            changes.append('%s: dest %s -> %s:443' % (ib.get('tag'), r.get(dest_key), sni))
            r[dest_key] = sni + ':443'
        names = [sni] + [n for n in r.get('serverNames', []) if n != sni]
        if names != r.get('serverNames'):
            changes.append('%s: serverNames -> %s' % (ib.get('tag'), names))
            r['serverNames'] = names
    return cfg, changes


def drop_old_sni(cfg):
    """Конец переходного периода: оставить только первое (текущее) имя."""
    cfg = copy.deepcopy(cfg)
    changes = []
    for ib in reality_inbounds(cfg):
        r = ib['streamSettings']['realitySettings']
        if len(r.get('serverNames', [])) > 1:
            changes.append('%s: serverNames %s -> %s' % (ib.get('tag'), r['serverNames'], r['serverNames'][:1]))
            r['serverNames'] = r['serverNames'][:1]
    return cfg, changes

# Приватные и служебные сети: адреса из них не считаются «публичными».
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10')]
# Протоколы и теги, которым исходящий адрес не нужен (нет сетевого соединения / служебный API).
NO_SOURCE_PROTOCOLS = ('blackhole', 'dns', 'loopback')
NO_SOURCE_TAGS = ('api',)


def check_ip(ip):
    # IPv4Address(123) тоже «валиден» (целое число), поэтому требуем именно строку.
    try:
        if not isinstance(ip, str):
            raise ValueError
        ipaddress.IPv4Address(ip)
    except ValueError:
        raise ValueError('@E:bad_ip|%s' % ip)


def check_port(port):
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError('@E:bad_port|%s' % port)


def public_ipv4(addrs):
    """Оставляет только публичные IPv4 (без loopback, частных, link-local и CGNAT)."""
    out = []
    for a in addrs:
        try:
            ip = ipaddress.IPv4Address(a)
        except ValueError:
            continue
        if not any(ip in n for n in PRIVATE_NETS):
            out.append(a)
    return out


def set_source(cfg, ip):
    """Исходящий адрес входа: sendThrough у всех outbound, кроме blackhole/dns/loopback и api."""
    check_ip(ip)
    cfg = copy.deepcopy(cfg)
    changes = []
    for o in cfg.get('outbounds', []):
        if o.get('protocol') in NO_SOURCE_PROTOCOLS or o.get('tag') in NO_SOURCE_TAGS:
            continue
        if o.get('sendThrough') != ip:
            o['sendThrough'] = ip
            changes.append('%s: sendThrough -> %s' % (o.get('tag'), ip))
    return cfg, changes


def entry_changes(cfg, exit_ip, sni, source_ip):
    """Правки входа: tune_entry (если задан sni) + set_source (если задан source_ip)."""
    changes = []
    if sni:
        cfg, c = tune_entry(cfg, exit_ip, sni)
        changes += c
    if source_ip:
        cfg, c = set_source(cfg, source_ip)
        changes += c
    return cfg, changes


def split_addr(token):
    """'ip:port' / '[::ffff:ip]:port' -> (ip, port). Go слушает dual-stack, и ss показывает IPv4 как mapped."""
    host, _, port = token.rpartition(':')
    host = host.strip('[]')
    if host.lower().startswith('::ffff:'):
        host = host[7:]
    return host, int(port) if port.isdigit() else None


def ss_conns(text):
    """Разбор `ss -Htn`: список ((локальный ip, порт), (удалённый ip, порт)).
    Колонки: [State] Recv-Q Send-Q Local Peer; с фильтром state колонки State может не быть."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if f and not f[0].isdigit():
            f = f[1:]  # отбрасываем State (ESTAB)
        if len(f) >= 4:
            out.append((split_addr(f[2]), split_addr(f[3])))
    return out


def ss_pairs(text):
    """Только локальные (ip, порт)."""
    return [local for local, _ in ss_conns(text)]


def from_source(ss_text, source_ip):
    """Есть ли среди соединений хоть одно с локального адреса source_ip."""
    return any(ip == source_ip for ip, _ in ss_pairs(ss_text))


def new_from_source(before_text, during_text, source_ip):
    """Среди соединений, появившихся МЕЖДУ снимками (то есть своих), есть ли с локального source_ip.
    Чужие уже открытые соединения звена в проверку не попадают."""
    before = set(ss_conns(before_text))
    new = [c for c in ss_conns(during_text) if c not in before]
    return any(local[0] == source_ip for local, _ in new)


def socks_reply_ok(reply):
    """Ответ socks5 на CONNECT (IPv4): 10 байт, версия 5 и код 0 (успех). Иначе соединения нет."""
    return len(reply) >= 10 and reply[0] == 5 and reply[1] == 0


def recv_upto(sock, n):
    """Читает до n байт (recv может вернуть меньше); короче n — значит, сокет закрылся."""
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def socks_hold(port, host, target_port):
    """Открывает соединение через временный socks5-клиент к публичному host:port (сырой CONNECT, без данных).
    Возвращает сокет — пока он открыт, звено вход->выход тоже открыто. None — соединение не установлено
    (ошибка сети или socks5 ответил отказом): тогда о звене ничего не известно."""
    sock = None
    try:
        sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        sock.sendall(b'\x05\x01\x00')
        if recv_upto(sock, 2) != b'\x05\x00':
            raise OSError('socks5 greeting')
        sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(host) + target_port.to_bytes(2, 'big'))
        if not socks_reply_ok(recv_upto(sock, 10)):
            raise OSError('socks5 connect')
        return sock
    except OSError:
        if sock:
            sock.close()
        return None


def count_conns(ss_text, ip, ports):
    """Сколько соединений пришло на локальный ip и один из портов (клиентские входы)."""
    return sum(1 for a, port in ss_pairs(ss_text) if a == ip and port in ports)



def probe_client(cfg, tag, sni, public_key, port):
    """Временный клиент для проверки «вход -> выход -> интернет» прямо с входного сервера."""
    ib = next(i for i in reality_inbounds(cfg) if i.get('tag') == tag)
    stream = ib['streamSettings']
    client = ib['settings']['clients'][0]
    user = {'id': client['id'], 'encryption': 'none'}
    if client.get('flow'):
        user['flow'] = client['flow']
    r = stream['realitySettings']
    out_stream = {
        'network': stream.get('network', 'tcp'), 'security': 'reality',
        'realitySettings': {'serverName': sni, 'fingerprint': 'firefox', 'publicKey': public_key,
                            'shortId': (r.get('shortIds') or [''])[0]},
    }
    if out_stream['network'] == 'xhttp':
        x = stream.get('xhttpSettings') or {}
        out_stream['xhttpSettings'] = {'path': x.get('path', '/'), 'mode': x.get('mode', 'auto')}
    return {
        'log': {'loglevel': 'none'},
        'inbounds': [{'listen': '127.0.0.1', 'port': port, 'protocol': 'socks', 'settings': {'udp': False}}],
        'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': ib['port'], 'users': [user]}]},
                       'streamSettings': out_stream}],
    }


def describe(cfg, exit_ip=None):
    """Сводка без секретов: что сейчас настроено."""
    info = {'inbounds': [], 'link': None}
    for ib in reality_inbounds(cfg):
        r = ib['streamSettings']['realitySettings']
        info['inbounds'].append({
            'tag': ib.get('tag'), 'port': ib.get('port'), 'network': ib['streamSettings'].get('network', 'tcp'),
            'dest': r.get('dest') or r.get('target'), 'serverNames': r.get('serverNames'),
            'clients': len(ib['settings']['clients']),
            'flows': sorted({c.get('flow') or '' for c in ib['settings']['clients']}),
        })
    if exit_ip:
        try:
            o = link_outbound(cfg, exit_ip)
            info['link'] = {'tag': o.get('tag'), 'network': o['streamSettings'].get('network', 'tcp'),
                            'flow': o['settings']['vnext'][0]['users'][0].get('flow') or '',
                            'port': o['settings']['vnext'][0].get('port')}
        except ValueError as e:
            info['link'] = str(e)
    return info


# ---------- работа на сервере ----------

def run(*cmd, timeout=30, data=None):
    # errors='replace': openssl s_client печатает сырые байты от сервера (кадр HTTP/2 SETTINGS),
    # и строгий UTF-8 падал бы на них с UnicodeDecodeError.
    return subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace',
                          timeout=timeout, input=data)


def temp_config_path(path):
    # Xray определяет формат конфига по расширению, поэтому временный файл тоже *.json.
    base = path[:-5] if path.endswith('.json') else path
    return base + '.tune-new.json'


def config_path():
    out = run('systemctl', 'cat', 'xray').stdout
    m = re.search(r'-c(?:onfig)?[ =](\S+\.json)', out)
    for p in ([m.group(1)] if m else []) + ['/etc/xray/config.json', '/usr/local/etc/xray/config.json']:
        if os.path.exists(p):
            return p
    raise RuntimeError('@E:xray_config_missing')


def public_key(private):
    out = run('xray', 'x25519', '-i', private).stdout
    m = re.search(r'^(?:Public key|Password(?: \(PublicKey\))?):\s*(\S+)', out, re.M | re.I)
    if not m:
        raise RuntimeError('@E:reality_pubkey')
    return m.group(1)


def parse_tls(text):
    # Полный вывод openssl s_client (без -brief: в кратком нет строки ALPN).
    return {'tls13': 'TLSv1.3' in text, 'h2': 'ALPN protocol: h2' in text, 'x25519': 'X25519' in text}


def sni_ok(sni):
    """Подходит ли сайт для Reality: TLS 1.3 + h2 + X25519, и куда он резолвится."""
    out = run('openssl', 's_client', '-connect', sni + ':443', '-servername', sni, '-tls1_3',
              '-groups', 'X25519', '-alpn', 'h2', data='', timeout=10)
    try:
        ip = socket.gethostbyname(sni)
    except OSError:
        ip = None
    return dict({'sni': sni, 'ip': ip}, **parse_tls(out.stdout + out.stderr))


def xray_show():
    out = run('systemctl', 'show', 'xray', '-p', 'ActiveState', '-p', 'NRestarts').stdout
    return dict(line.split('=', 1) for line in out.splitlines() if '=' in line)


def xray_stable(show=None, sleep=time.sleep, polls=20, need=5):
    """Служба здорова, только если `need` опросов подряд (раз в секунду) она active
    и счётчик перезапусков не растёт. Одиночный «active» в цикле падений не считается:
    именно так 2026-11-10 проверка пропустила permission denied на выходе."""
    show = show or xray_show
    streak, restarts = 0, None
    for _ in range(polls):
        sleep(1)
        s = show()
        if s.get('ActiveState') == 'active' and (restarts is None or s.get('NRestarts') == restarts):
            streak += 1
            restarts = s.get('NRestarts')
            if streak >= need:
                return True
        else:
            streak, restarts = 0, None
    return False


def xray_active():
    return xray_stable()


def deadman_stopped(is_active_rc):
    """Мёртвая рука снята, если после stop `systemctl is-active` её не видит (rc != 0:
    inactive или юнит вообще не загружен). Код самого stop не важен: для незагруженного
    юнита он ненулевой, хотя таймера и так нет."""
    return is_active_rc != 0


def stop_deadman():
    run('systemctl', 'stop', TIMER + '.timer')
    run('systemctl', 'reset-failed', TIMER + '.service', TIMER + '.timer')
    if not deadman_stopped(run('systemctl', 'is-active', '--quiet', TIMER + '.timer').returncode):
        raise RuntimeError('@E:guard_stop_failed')


def preserve_owner(source, destination):
    # copy2/copymode НЕ переносят UID/GID. Без chown root:xray превращается
    # в root:root, и служба под пользователем xray теряет доступ к JSON.
    st = os.stat(source)
    os.chown(destination, st.st_uid, st.st_gid)
    shutil.copymode(source, destination)


def copy_config(source, destination):
    shutil.copy2(source, destination)
    preserve_owner(source, destination)


def validate_service_config(path):
    # Проверка от root скрывала permission denied у реальной службы.
    identity = run('systemctl', 'show', 'xray', '-p', 'User', '--value')
    if identity.returncode:
        raise RuntimeError('@E:xray_user_unknown')
    user = identity.stdout.strip() or 'root'
    test = run('runuser', '-u', user, '--', 'xray', 'run', '-test', '-format', 'json', '-config', path, timeout=60)
    if test.returncode:
        raise RuntimeError('@E:config_test_as_user|%s|%s' % (user, path))

def local_addrs():
    """Публичные IPv4 на интерфейсах сервера (из `ip -4 -o addr show`)."""
    out = run('ip', '-4', '-o', 'addr', 'show').stdout
    return public_ipv4(re.findall(r'inet (\d+\.\d+\.\d+\.\d+)/', out))


def addrs(_req):
    return {'ok': True, 'addrs': local_addrs()}


def precheck_source(req):
    """Можно ли выходить с адреса sourceIp: до выхода (TCP на звено) и в интернет."""
    ip = req['sourceIp']
    check_ip(ip)
    check_ip(req['exitIp'])
    check_port(req['linkPort'])
    if ip not in local_addrs():
        raise ValueError('@E:source_not_local|%s' % ip)
    exit_ok = False
    sock = socket.socket()
    try:
        sock.settimeout(8)
        sock.bind((ip, 0))
        sock.connect((req['exitIp'], req['linkPort']))
        exit_ok = True
    except OSError:
        pass
    finally:
        sock.close()
    code = run('curl', '-s', '-m', '10', '--interface', ip, '-o', '/dev/null', '-w', '%{http_code}',
               'https://www.gstatic.com/generate_204', timeout=15).stdout.strip()
    internet = code == '204'
    return {'ok': exit_ok and internet, 'exit': exit_ok, 'internet': internet}


def conns(req):
    """Установленные TCP на локальный ip и клиентские порты Reality-входов."""
    check_ip(req['ip'])
    with open(config_path(), encoding='utf-8') as f:
        cfg = json.load(f)
    ports = {ib['port'] for ib in reality_inbounds(cfg)}
    text = run('ss', '-Htn', 'state', 'established').stdout
    return {'ok': True, 'count': count_conns(text, req['ip'], ports)}



def apply(req):
    path = config_path()
    if run('systemctl', 'is-active', TIMER + '.timer').returncode == 0:
        raise RuntimeError('@E:guard_pending')
    validate_service_config(path)
    with open(path, encoding='utf-8') as f:
        cfg = json.load(f)
    if req['role'] == 'exit':
        new, changes = tune_exit(cfg)
    elif req.get('dropOld'):
        new, changes = drop_old_sni(cfg)
    else:
        sni = req.get('sni')
        source = req.get('sourceIp')
        if sni:
            check = sni_ok(sni)
            if not (check['tls13'] and check['h2'] and check['x25519']):
                return {'ok': False, 'error': '@E:sni_unsuitable|%s|%s' % (sni, check)}
        if source:
            # порт звена берём из конфига: тот же, что отдаёт describe как link.port
            port = link_outbound(cfg, req['exitIp'])['settings']['vnext'][0]['port']
            pre = precheck_source({'sourceIp': source, 'exitIp': req['exitIp'], 'linkPort': port})
            if not pre['exit']:
                return {'ok': False, 'error': '@E:source_no_exit|%s' % source}
        new, changes = entry_changes(cfg, req['exitIp'], sni, source)
    if not changes:
        return {'ok': True, 'changes': [], 'note': '@E:already_configured'}

    tmp = temp_config_path(path)
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(new, f, indent=2, ensure_ascii=False)
    preserve_owner(path, tmp)
    validate_service_config(tmp)
    test = run('xray', 'run', '-test', '-config', tmp, timeout=60)
    if test.returncode != 0:
        os.remove(tmp)
        tail = (test.stdout + test.stderr).strip().splitlines()[-1:] or ['']
        return {'ok': False, 'error': '@E:xray_test_failed|' + tail[0][:200].replace('|', '/')}

    backup = '%s.bak.tune.%s.%s' % (path, time.strftime('%Y%m%dT%H%M%S'), time.time_ns())
    copy_config(path, backup)
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(LAST_BACKUP, 'w') as f:
        f.write(backup)

    # Отсутствующий старый таймер нормален; действующий означает незавершённую
    # операцию. Не снимаем чужую защиту и не продолжаем без новой.
    run('systemctl', 'reset-failed', TIMER + '.service', TIMER + '.timer')
    restore = 'cp -p -- %s %s && systemctl restart xray' % (shlex.quote(backup), shlex.quote(path))
    armed = run('systemd-run', '--unit=' + TIMER, '--on-active=%d' % DEADMAN, '/bin/sh', '-c', restore)
    if armed.returncode != 0 or run('systemctl', 'is-active', TIMER + '.timer').returncode != 0:
        raise RuntimeError('@E:guard_not_started')

    os.replace(tmp, path)
    run('systemctl', 'restart', 'xray', timeout=60)
    if not xray_active():
        copy_config(backup, path)
        run('systemctl', 'restart', 'xray', timeout=60)
        recovered = xray_active()
        if recovered:
            stop_deadman()
        return {'ok': False, 'error': '@E:xray_rollback_recovered' if recovered else '@E:xray_rollback_still_down'}
    return {'ok': True, 'changes': changes, 'deadman': DEADMAN}


def probe(req):
    """Проверка с входа: каждый вход Reality × каждое имя SNI -> через выход в интернет."""
    path = config_path()
    source = req.get('sourceIp')
    if source:
        check_ip(source)
        check_ip(req['exitIp'])
    with open(path, encoding='utf-8') as f:
        cfg = json.load(f)
    results = []
    for ib in reality_inbounds(cfg):
        r = ib['streamSettings']['realitySettings']
        pbk = public_key(r['privateKey'])
        for sni in r.get('serverNames', []):
            client = probe_client(cfg, ib.get('tag'), sni, pbk, PROBE_PORT)
            cpath = '/run/vpsmon-probe.json'
            old = os.umask(0o077)
            with open(cpath, 'w') as f:
                json.dump(client, f)
            os.umask(old)
            proc = subprocess.Popen(['xray', 'run', '-config', cpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            hold = None
            from_src = True
            hold_failed = False
            try:
                time.sleep(2)
                proxy = 'socks5h://127.0.0.1:%d' % PROBE_PORT
                code = run('curl', '-s', '-m', '15', '-x', proxy, '-o', '/dev/null', '-w', '%{http_code}',
                           'https://www.gstatic.com/generate_204', timeout=20).stdout.strip()
                if source:
                    # Снимок звена до и во время держания соединения на публичный адрес через временный
                    # клиент (1.1.1.1 идёт через звено; приватные/TEST-NET вход блокирует сам).
                    # Своё соединение = появилось только во втором снимке.
                    before = run('ss', '-Htn', 'state', 'established', 'dst', req['exitIp']).stdout
                    hold = socks_hold(PROBE_PORT, '1.1.1.1', 443)
                    if hold:
                        time.sleep(1.5)
                        during = run('ss', '-Htn', 'state', 'established', 'dst', req['exitIp']).stdout
                        from_src = new_from_source(before, during, source)
                    else:
                        # Соединение через звено не открылось: адрес звена не проверить.
                        from_src = False
                        hold_failed = True
                ip = run('curl', '-s', '-m', '15', '-x', proxy, 'https://api.ipify.org', timeout=20).stdout.strip()
            finally:
                if hold:
                    hold.close()
                proc.kill()
                proc.wait()
                os.remove(cpath)
            ok = code == '204' and ip == req['exitIp'] and (from_src or not source)
            res = {'inbound': ib.get('tag'), 'sni': sni, 'http': code, 'exitIp': ip, 'ok': ok}
            if source:
                res['fromSource'] = from_src
                if hold_failed:
                    res['holdFailed'] = True
            results.append(res)
    return {'ok': all(x['ok'] for x in results) and bool(results), 'probes': results}


def rollback(_req):
    try:
        with open(LAST_BACKUP) as f:
            backup = f.read().strip()
    except FileNotFoundError:
        return {'ok': False, 'error': '@E:no_backup_record'}
    if not os.path.exists(backup):
        return {'ok': False, 'error': '@E:backup_missing|' + backup}
    validate_service_config(backup)
    copy_config(backup, config_path())
    run('systemctl', 'restart', 'xray', timeout=60)
    active = xray_active()
    if active and run('systemctl', 'is-active', TIMER + '.timer').returncode == 0:
        stop_deadman()
    return {'ok': active, 'restored': os.path.basename(backup)}


def confirm(_req):
    stop_deadman()
    return {'ok': True}


def plan(req):
    with open(config_path(), encoding='utf-8') as f:
        cfg = json.load(f)
    info = {'ok': True, 'now': describe(cfg, req.get('exitIp') if req['role'] == 'entry' else None),
            'xray': run('xray', 'version').stdout.splitlines()[:1]}
    try:
        validate_service_config(config_path())
        if req['role'] == 'exit':
            _, info['changes'] = tune_exit(cfg)
        elif req.get('dropOld'):
            _, info['changes'] = drop_old_sni(cfg)
        else:
            _, info['changes'] = entry_changes(cfg, req['exitIp'], req.get('sni'), req.get('sourceIp'))
            if req.get('sni'):
                info['sniCheck'] = sni_ok(req['sni'])
    except (ValueError, RuntimeError) as e:
        info.update(ok=False, error=str(e))
    return info


ACTIONS = {'plan': plan, 'apply': apply, 'probe': probe, 'confirm': confirm, 'rollback': rollback,
           'addrs': addrs, 'precheck-source': precheck_source, 'conns': conns}

if __name__ == '__main__':
    try:
        request = json.loads(base64.b64decode(sys.argv[1]))
        result = ACTIONS[request['action']](request)
    except Exception as e:  # noqa: BLE001 — любая ошибка возвращается как JSON
        result = {'ok': False, 'error': str(e)[:300]}
    print(json.dumps(result, ensure_ascii=False))

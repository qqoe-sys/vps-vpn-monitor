#!/usr/bin/env python3
# step:sni-probe
# Проверяет с самого сервера, какие сайты подходят для маскировки. Ничего не меняет.
# Ищет и "соседей": сайты на соседних IP той же сети выглядят для цензора естественнее всего.
import base64
import http.client
import json
import re
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

# Соседей ищем по всей /24 (.1-.254, кроме базового адреса): настоящие соседи бывают далеко от базы.
TCP_POOL = 64
CERT_POOL = 16


def run(cmd, data=None, timeout=8):
    try:
        return subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=timeout, errors='replace').stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def s_client(target, servername):
    return run(['openssl', 's_client', '-connect', target + ':443', '-servername', servername,
                '-tls1_3', '-groups', 'X25519', '-alpn', 'h2', '-brief'], data='', timeout=6) + run(
        ['openssl', 's_client', '-connect', target + ':443', '-servername', servername,
         '-tls1_3', '-groups', 'X25519', '-alpn', 'h2'], data='', timeout=6)


def redirects_away(domain):
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(domain, 443, timeout=5, context=ctx)
    try:
        conn.request('HEAD', '/', headers={'User-Agent': 'Mozilla/5.0'})
        res = conn.getresponse()
        location = res.getheader('Location') or ''
        if 300 <= res.status < 400 and location.startswith('http'):
            host = re.sub(r'^https?://', '', location).split('/')[0].split(':')[0].lower()
            return host.removeprefix('www.') != domain.lower().removeprefix('www.')
        return False
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return True
    finally:
        conn.close()


def same_net(ip, base):
    # Тот же /24? Домен "настоящий сосед", если его A-запись в одной /24 с базовым IP.
    try:
        a = ip.split('.')[:3]
        b = base.split('.')[:3]
        return len(a) == 3 and a == b and all(0 <= int(x) <= 255 for x in a)
    except (AttributeError, ValueError):
        return False


def same_net_any(ips, base):
    # Хоть одна A-запись в той же /24?
    return any(same_net(ip, base) for ip in (ips or []))


def valid_ipv4(value):
    # Строгий IPv4: четыре десятичных октета 0-255.
    if not isinstance(value, str) or not re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', value):
        return False
    return all(int(x) <= 255 for x in value.split('.'))


def subnet_hosts(base):
    # Все адреса /24 базового IP (.1-.254), кроме самого базового.
    a, b, c, d = base.split('.')
    return [f'{a}.{b}.{c}.{n}' for n in range(1, 255) if n != int(d)]


def resolve(domain):
    # Все IPv4 A-записи домена.
    try:
        return socket.gethostbyname_ex(domain)[2]
    except OSError:
        return []


def check(domain, base=None):
    started = time.monotonic()
    try:
        socket.create_connection((domain, 443), timeout=4).close()
    except OSError:
        return None
    ms = round((time.monotonic() - started) * 1000)
    out = s_client(domain, domain)
    return {
        'domain': domain,
        'ms': ms,
        'tls13': 'TLSv1.3' in out,
        'h2': bool(re.search(r'ALPN protocol: h2', out)),
        'x25519': 'X25519' in out,
        'redirect': redirects_away(domain),
        'sameNet': same_net_any(resolve(domain), base),
    }


def own_ip():
    out = run(['ip', '-4', 'route', 'get', '1.1.1.1'])
    m = re.search(r'src (\d+\.\d+\.\d+\.\d+)', out)
    return m.group(1) if m else None


def port_open(ip):
    # Фаза 1: дешёвая проверка TCP:443.
    try:
        socket.create_connection((ip, 443), timeout=1.5).close()
        return True
    except OSError:
        return False


def cert_domain(ip):
    # Фаза 2: имя из сертификата (тяжёлый openssl, только для живых адресов).
    pem = run(['openssl', 's_client', '-connect', ip + ':443', '-tls1_3'], data='', timeout=5)
    san = run(['openssl', 'x509', '-noout', '-ext', 'subjectAltName'], data=pem, timeout=5)
    for name in re.findall(r'DNS:([^,\s]+)', san):
        if '*' not in name:
            return name
    return None


def scan(hosts, is_open=port_open, get_cert=cert_domain):
    # Две фазы: сначала TCP по всем адресам широким пулом, затем openssl только по живым узким:
    # много одновременных рукопожатий на слабом VPS не укладываются в таймаут.
    with ThreadPoolExecutor(TCP_POOL) as pool:
        live = [h for h, ok in zip(hosts, pool.map(is_open, hosts)) if ok]
    with ThreadPoolExecutor(CERT_POOL) as pool:
        return [x for x in pool.map(get_cert, live) if x]


def neighbours(from_ip=None):
    ip = from_ip or own_ip()
    if not ip:
        return []
    return scan(subnet_hosts(ip))


def main():
    request = json.loads(base64.b64decode(sys.argv[1]))
    domains = list(request['candidates'])
    # Базовый IP: заданный (мастер смены IP) или собственный исходящий адрес сервера.
    base = request.get('fromIp') or own_ip()
    if request.get('fromIp') and not valid_ipv4(base):
        print('@E:bad_from_ip|%s' % str(base)[:40], file=sys.stderr)
        sys.exit(1)
    if request.get('subnetScan'):
        domains += neighbours(base)
    with ThreadPoolExecutor(8) as pool:
        results = [r for r in pool.map(lambda d: check(d, base), list(dict.fromkeys(domains))) if r]
    print(json.dumps(results))


if __name__ == '__main__':
    main()

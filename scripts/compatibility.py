import base64
import hashlib
import tarfile
import io
import json
import os
import pathlib
import secrets
import shutil
import socket
import struct
import subprocess
import time
import urllib.request

root = pathlib.Path(__file__).resolve().parent
work = root / 'fixtures'
work.mkdir(mode=0o700, exist_ok=True)
kind = __import__('sys').argv[1]
shutil.copy2(root / 'echo.go', work / 'echo.go')
dockerfile = 'FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build\nCOPY echo.go /src/echo.go\nRUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /out/echo-test /src/echo.go\nFROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf\nCOPY --from=build /out/echo-test /usr/local/bin/echo-test\n'
if kind == 'frp':
    archive = urllib.request.urlopen('https://github.com/fatedier/frp/releases/download/v0.37.1/frp_0.37.1_linux_amd64.tar.gz', timeout=60).read()
    assert hashlib.sha256(archive).hexdigest() == '9e438fb5d3a30b72fc8f7facc60cadf89a2dbab513c19f527fc2a0c74f5041c8'
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as package:
        member = next(m for m in package.getmembers() if m.name.endswith('/frpc'))
        (work / 'old-frpc').write_bytes(package.extractfile(member).read())
    (work / 'old-frpc').chmod(0o755)
    dockerfile += 'COPY old-frpc /usr/local/bin/old-frpc\n'
dockerfile += 'USER 65532:65532\n'
(work / 'Dockerfile').write_text(dockerfile)
kind = __import__('sys').argv[1]
suffix = secrets.token_hex(3)
network = 'security-compat-' + kind + '-' + suffix
containers = []


def cmd(args, **kwargs):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, **kwargs).strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(error.output[-1500:]) from None


def run(name, image, args, ports=(), mounts=(), alias=None):
    full_name = network + '-' + name
    command = ['docker', 'run', '-d', '--name', full_name, '--platform', 'linux/amd64', '--network', network,
               '--read-only', '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges', '--memory', '256m', '--cpus', '1']
    if alias:
        command += ['--network-alias', alias]
    for port in ports:
        command += ['-p', port]
    for mount in mounts:
        command += ['-v', mount]
    command += [image, *args]
    cmd(command)
    containers.append(full_name)
    return full_name


def echo_tcp(port):
    payload = b'selfhosts-tcp-' + secrets.token_bytes(20)
    with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
        sock.sendall(payload)
        assert sock.recv(len(payload)) == payload


def echo_udp(port):
    payload = b'selfhosts-udp-' + secrets.token_bytes(20)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.sendto(payload, ('127.0.0.1', port))
        assert sock.recv(65535) == payload


def retry(fn, seconds=35):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            return fn()
        except (OSError, AssertionError, RuntimeError) as error:
            last = error
            time.sleep(1)
    raise RuntimeError('Compatibility probe failed: ' + repr(last))


result = {'kind': kind, 'network': network}
try:
    cmd(['docker', 'build', '--platform', 'linux/amd64', '--network', 'none', '-t', 'security-fixtures:local', str(work)])
    cmd(['docker', 'network', 'create', '--internal', network])
    echo = run('echo', 'security-fixtures:local', ['/usr/local/bin/echo-test'], alias='echo')
    echo_ip = json.loads(cmd(['docker', 'inspect', echo]))[0]['NetworkSettings']['Networks'][network]['IPAddress']
    if kind == 'frp':
        token = secrets.token_urlsafe(32)
        auth_token = '' if '--empty-token' in __import__('sys').argv else token
        server = work / ('frps-' + suffix + '.ini')
        client = work / ('frpc-' + suffix + '.ini')
        server.write_text('[common]\nbind_addr = 0.0.0.0\nbind_port = 7000\ntoken = ' + auth_token + '\nlog_file = console\ndashboard_addr = 0.0.0.0\ndashboard_port = 7900\ndashboard_user = fixture\ndashboard_pwd = ' + token + '\n')
        client.write_text('[common]\nserver_addr = frps\nserver_port = 7000\ntoken = ' + auth_token + '\nlog_file = console\n[echo-tcp]\ntype = tcp\nlocal_ip = ' + echo_ip + '\nlocal_port = 18080\nremote_port = 17100\n[echo-udp]\ntype = udp\nlocal_ip = ' + echo_ip + '\nlocal_port = 18081\nremote_port = 17101\n[echo-stcp]\ntype = stcp\nsk = '+token+'\nlocal_ip = '+echo_ip+'\nlocal_port = 18080\n[echo-stcp-visitor]\ntype = stcp\nrole = visitor\nserver_name = echo-stcp\nsk = '+token+'\nbind_addr = 0.0.0.0\nbind_port = 17102\n')
        server.chmod(0o644)
        # Synthetic credentials only; parent directory remains mode 0700.
        client.chmod(0o644)
        srv = run('server', os.environ.get('CANDIDATE_IMAGE', 'release-scan:local'), ['frps', '-c', '/etc/frp/frps.ini'],
                  ports=['127.0.0.1:21700:17100/tcp', '127.0.0.1:21701:17101/udp', '127.0.0.1:27900:7900/tcp'],
                  mounts=[str(server) + ':/etc/frp/frps.ini:ro'], alias='frps')
        retry(lambda: cmd(['docker','exec','-e','FIXTURE_AUTH',echo,'/usr/local/bin/echo-test','http','frps:7900'],env=dict(os.environ,FIXTURE_AUTH='fixture:'+token)))
        old = run('old-client', 'security-fixtures:local', ['/usr/local/bin/old-frpc', '-c', '/tmp-config/frpc.ini'],
                  mounts=[str(client) + ':/tmp-config/frpc.ini:ro'], alias='old-frpc')
        retry(lambda: cmd(['docker','exec',echo,'/usr/local/bin/echo-test','tcp','frps:17100']))
        retry(lambda: cmd(['docker','exec',echo,'/usr/local/bin/echo-test','udp','frps:17101']))
        retry(lambda: cmd(['docker','exec',echo,'/usr/local/bin/echo-test','tcp','old-frpc:17102']))
        cmd(['docker','exec','-e','FIXTURE_AUTH',echo,'/usr/local/bin/echo-test','http','frps:7900'],env=dict(os.environ,FIXTURE_AUTH='fixture:'+token))
        result.update(server='0.72.0 patched', client='0.37.1', TCP=True, UDP=True, STCP=True, global_auth_token=bool(auth_token), embedded_dashboard_HTTP=200)
    elif kind == 'sslocal':
        key = base64.b64encode(secrets.token_bytes(32)).decode()
        server_config = work / ('ssserver-' + suffix + '.json')
        client_config = work / ('sslocal-' + suffix + '.json')
        common = {'password': key, 'method': '2022-blake3-aes-256-gcm', 'mode': 'tcp_and_udp'}
        server_config.write_text(json.dumps({**common, 'server': '0.0.0.0', 'server_port': 8388}))
        client_config.write_text(json.dumps({**common, 'server': 'ssserver', 'server_port': 8388,
                                             'local_address': '0.0.0.0', 'local_port': 1080}))
        for file in [server_config, client_config]:
            file.chmod(0o644)
        srv = run('old-server', 'ghcr.io/shadowsocks/ssserver-rust@sha256:85d01da9879b30b0784aea2b5ffceb5234d59cd81082064c08ebb113324e1359',
                  ['ssserver', '-c', '/tmp-config/server.json'], mounts=[str(server_config) + ':/tmp-config/server.json:ro'], alias='ssserver')
        cli = run('new-client', os.environ.get('CANDIDATE_IMAGE', 'release-scan:local'), ['sslocal', '-c', '/tmp-config/client.json'], alias='sslocal',
                  ports=['127.0.0.1:21080:1080/tcp', '127.0.0.1:21080:1080/udp'], mounts=[str(client_config) + ':/tmp-config/client.json:ro'])

        def receive(sock, count):
            out = b''
            while len(out) < count:
                part = sock.recv(count - len(out))
                assert part
                out += part
            return out

        def socks(command, ip, port):
            sock = socket.create_connection(('127.0.0.1', 21080), timeout=4)
            sock.sendall(b'\x05\x01\x00')
            assert receive(sock, 2) == b'\x05\x00'
            sock.sendall(bytes([5, command, 0, 1]) + socket.inet_aton(ip) + struct.pack('!H', port))
            header = receive(sock, 4)
            assert header[:2] == b'\x05\x00'
            if header[3] == 1:
                receive(sock, 6)
            elif header[3] == 4:
                receive(sock, 18)
            else:
                receive(sock, receive(sock, 1)[0] + 2)
            return sock

        def tcp():
            with socks(1, echo_ip, 18080) as conn:
                payload = secrets.token_bytes(48)
                conn.sendall(payload)
                assert receive(conn, len(payload)) == payload

        def udp():
            with socks(3, '0.0.0.0', 0) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
                conn.settimeout(5)
                payload = secrets.token_bytes(48)
                conn.sendto(b'\0\0\0\x01' + socket.inet_aton(echo_ip) + struct.pack('!H', 18081) + payload, ('127.0.0.1', 21080))
                data = conn.recv(65535)
                assert data[:4] == b'\0\0\0\x01' and data[10:] == payload

        retry(lambda: cmd(['docker','exec',echo,'/usr/local/bin/echo-test','socks-tcp','sslocal:1080',echo_ip+':18080']))
        retry(lambda: cmd(['docker','exec',echo,'/usr/local/bin/echo-test','socks-udp','sslocal:1080',echo_ip+':18081']))
        result.update(client='1.25.0 patched', server='Shadowsocks 1.24.0', cipher='2022-blake3-aes-256-gcm', SOCKS5_TCP=True, SOCKS5_UDP=True)
    else:
        raise ValueError(kind)
    result['passed'] = True
except BaseException:
    for name in containers:
        state = subprocess.run(['docker', 'inspect', '--format', '{{json .State}}', name], capture_output=True, text=True)
        log = subprocess.run(['docker', 'logs', '--tail', '30', name], capture_output=True, text=True)
        print(name, state.stdout, log.stdout, log.stderr, flush=True)
    raise
finally:
    for name in containers:
        logs = subprocess.run(['docker', 'logs', name], capture_output=True, text=True)
        (work / (name + '.log')).write_text(logs.stdout + '\n' + logs.stderr)
        subprocess.run(['docker', 'stop', '--time', '10', name], capture_output=True)
    # Retain stopped fixtures, images and isolated networks; no deletion authorized.
    for file in work.glob('*.ini'):
        file.chmod(0o600)
    for file in work.glob('*.json'):
        file.chmod(0o600)
    (root / 'compatibility-result.json').write_text(json.dumps(result, indent=2))
print(json.dumps(result), flush=True)

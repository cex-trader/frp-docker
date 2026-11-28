"""Private macOS STCP visitor configuration and verified Docker image updates."""
import argparse
import configparser
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / '.local'
CONFIG = ROOT / 'frpc.ini'
GENERATED = LOCAL / 'frpc.container.ini'
OVERRIDE = LOCAL / 'compose.client.mac.json'


def render_config(text):
    config = configparser.ConfigParser(interpolation=None)
    config.optionxform = str
    config.read_string(text)
    if not config.has_section('common') or not config['common'].get('token'):
        raise ValueError('A private [common] token is required')
    ports = []
    for section in config.sections():
        if section == 'common':
            continue
        entry = config[section]
        if entry.get('type') != 'stcp' or entry.get('role') != 'visitor':
            raise ValueError('The macOS helper supports STCP visitor sections only')
        port = int(entry['bind_port'])
        if not 1 <= port <= 65535 or any(item['port'] == port for item in ports):
            raise ValueError('Visitor ports must be unique and in range 1-65535')
        entry['bind_addr'] = '0.0.0.0'
        name = entry.get('server_name', section).lower()
        prefix = 'SSH-' if 'ssh' in name else 'RFB ' if 'vnc' in name else None
        ports.append({'port': port, 'prefix': prefix})
    if not ports:
        raise ValueError('No STCP visitor ports found')
    output = io.StringIO()
    config.write(output)
    return output.getvalue(), ports


def command(args, timeout=180):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Command failed: ' + result.stderr[-1200:])
    return result.stdout


def prepare():
    if sys.platform != 'darwin':
        raise ValueError('Use this helper on macOS; Linux clients can use the base Compose file')
    os.umask(0o077)
    LOCAL.mkdir(mode=0o700, exist_ok=True)
    LOCAL.chmod(0o700)
    text, ports = render_config(CONFIG.read_text())
    pending = LOCAL / 'frpc.container.pending'
    pending.write_text(text)
    pending.chmod(0o600)
    os.replace(pending, GENERATED)
    override = {'services': {'frpc': {
        'network_mode': 'bridge',
        'volumes': [{'type': 'bind', 'source': str(GENERATED), 'target': '/etc/frp/frpc.ini', 'read_only': True}],
        'ports': [{'target': item['port'], 'published': str(item['port']), 'host_ip': '127.0.0.1', 'protocol': 'tcp'} for item in ports],
    }}}
    pending = LOCAL / 'compose.client.mac.pending'
    pending.write_text(json.dumps(override, indent=2))
    os.replace(pending, OVERRIDE)
    return ports


def compose(*args, extra=None, timeout=180):
    command_line = ['docker', 'compose', '--project-directory', str(ROOT), '--env-file', str(ROOT / '.env'), '-f', str(ROOT / 'docker-compose.client.yml'), '-f', str(OVERRIDE)]
    if extra:
        command_line += ['-f', str(extra)]
    return command(command_line + list(args), timeout=timeout)


def settings():
    return json.loads(compose('config', '--format', 'json'))['services']['frpc']


def probe(ports, timeout=60):
    deadline = time.monotonic() + timeout
    for item in ports:
        while True:
            try:
                with socket.create_connection(('127.0.0.1', item['port']), timeout=5) as connection:
                    connection.settimeout(5)
                    if item['prefix'] and not connection.recv(100).startswith(item['prefix'].encode()):
                        raise ValueError('Unexpected service greeting')
                break
            except (OSError, ValueError):
                if time.monotonic() > deadline:
                    raise RuntimeError('Protocol verification failed on localhost port ' + str(item['port']))
                time.sleep(1)
    return [{'port': item['port'], 'protocol': item['prefix'] or 'TCP', 'passed': True} for item in ports]


def canary(ports, override_image=None):
    service = settings()
    image = override_image or service['image']
    name = 'frpc-macos-canary-' + str(time.time_ns())
    args = ['docker', 'run', '-d', '--name', name, '--platform', service.get('platform', 'linux/amd64'),
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m',
            '-v', str(GENERATED) + ':/etc/frp/frpc.ini:ro']
    for item in ports:
        args += ['-p', '127.0.0.1::' + str(item['port']) + '/tcp']
    command(args + [image, 'frpc', '-c', '/etc/frp/frpc.ini'])
    try:
        container = json.loads(command(['docker', 'inspect', name]))[0]
        mapped = []
        for item in ports:
            bindings = container['NetworkSettings']['Ports'][str(item['port']) + '/tcp']
            if not bindings or any(binding['HostIp'] != '127.0.0.1' for binding in bindings):
                raise ValueError('Canary port was not restricted to loopback')
            mapped.append(dict(item, port=int(bindings[0]['HostPort'])))
        result = {'image_id': container['Image'], 'probes': probe(mapped), 'passed': True}
        (LOCAL / 'canary-proof.json').write_text(json.dumps(result, indent=2))
        return result
    finally:
        command(['docker', 'stop', '--time', '5', name])


def update():
    stamp = str(time.time_ns())
    backup = LOCAL / 'updates' / stamp
    backup.mkdir(mode=0o700, parents=True)
    for path in [GENERATED, OVERRIDE]:
        if path.exists():
            shutil.copy2(path, backup / path.name)
    ports = prepare()
    service = settings()
    name = service.get('container_name', 'frpc')
    old = subprocess.run(['docker', 'inspect', name], capture_output=True, text=True)
    previous = json.loads(old.stdout)[0] if old.returncode == 0 else None
    if previous:
        labels = previous['Config'].get('Labels') or {}
        if labels.get('com.docker.compose.service') != 'frpc' or labels.get('com.docker.compose.project.working_dir') != str(ROOT):
            raise ValueError('Existing container is not a managed frpc service')
        tag = 'local/frpc-macos-rollback:' + stamp
        command(['docker', 'tag', previous['Image'], tag])
        (backup / 'rollback.json').write_text(json.dumps({'services': {'frpc': {'image': tag, 'pull_policy': 'never'}}}))
    deployment_started = False
    try:
        print('Pulling the published image and checking temporary visitor ports', flush=True)
        compose('pull', 'frpc', timeout=600)
        canary(ports)
        deployment_started = True
        compose('up', '-d', '--no-deps', '--no-build', '--pull', 'never', '--force-recreate', 'frpc')
        result = {'passed': True, 'probes': probe(ports)}
        (LOCAL / 'last-update.json').write_text(json.dumps(result, indent=2))
        print('frpc updated; localhost visitor protocols passed')
    except Exception:
        if previous:
            for path in [GENERATED, OVERRIDE]:
                saved = backup / path.name
                if saved.exists():
                    shutil.copy2(saved, path)
            if deployment_started:
                compose('up', '-d', '--no-deps', '--no-build', '--pull', 'never', '--force-recreate', 'frpc', extra=backup / 'rollback.json')
                print('Update failed; previous image and generated configuration restored', file=sys.stderr)
            else:
                print('Pull or canary failed; active container was not restarted', file=sys.stderr)
        elif deployment_started:
            created = subprocess.run(['docker', 'inspect', name], capture_output=True, text=True)
            if created.returncode == 0:
                container = json.loads(created.stdout)[0]
                if container['State']['Running'] and (container['Config'].get('Labels') or {}).get('com.docker.compose.project.working_dir') == str(ROOT):
                    command(['docker', 'stop', '--time', '5', name])
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['prepare', 'canary', 'probe', 'update'], nargs='?', default='update')
    parser.add_argument('--image')
    args = parser.parse_args()
    os.umask(0o077)
    LOCAL.mkdir(mode=0o700, exist_ok=True)
    with (LOCAL / 'update.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == 'update':
            update()
        else:
            ports = prepare()
            if args.action == 'canary':
                print(json.dumps(canary(ports, args.image)))
            elif args.action == 'probe':
                print(json.dumps(probe(ports)))
            else:
                print('Private macOS visitor configuration prepared')

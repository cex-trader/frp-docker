"""Validate complete scan evidence and publish the exact validated amd64 image."""
import argparse
import gzip
import shutil
import time
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

BLOCKED = {'HIGH', 'CRITICAL'}


def clean_results(report):
    if report.get('SchemaVersion') != 2 or not isinstance(report.get('Results'), list):
        raise ValueError('Incomplete vulnerability report')
    if any(v.get('Severity') in BLOCKED for r in report['Results'] for v in r.get('Vulnerabilities') or []):
        raise ValueError('HIGH or CRITICAL vulnerability blocks release, including unfixed findings')
    return report['Results']


def validate_report(report, image, kind):
    if image.get('Architecture') != 'amd64' or image.get('Os') != 'linux':
        raise ValueError('Wrong runtime platform')
    if report.get('Metadata', {}).get('ImageID') != image.get('Id'):
        raise ValueError('Scan does not match the built image')
    results = clean_results(report)
    if not any(r.get('Class') == 'os-pkgs' and r.get('Packages') for r in results):
        raise ValueError('Missing OS package coverage')
    language = 'gobinary' if kind == 'frp' else 'rustbinary'
    binary = [r for r in results if r.get('Type') == language and r.get('Packages')]
    if not binary:
        raise ValueError('Missing application binary dependency coverage')
    packages = {(p['Name'], p.get('Version', '')) for r in binary for p in r['Packages']}
    required = {('github.com/go-jose/go-jose/v4', 'v4.1.9')} if kind == 'frp' else {(name, '0.26.2') for name in ('hickory-net', 'hickory-proto', 'hickory-resolver')}
    if not required.issubset(packages):
        raise ValueError('Required dependency patches are absent from the runtime binary')
    return image['Id']


def validate_dependencies(report, kind):
    results = clean_results(report)
    expected = 'npm' if kind == 'frp' else 'cargo'
    if not any(r.get('Type') == expected and r.get('Packages') for r in results):
        raise ValueError('Missing frontend or Rust lockfile scan')
    if kind == 'frp':
        names = {p['Name'] for r in results if r.get('Type') == 'npm' for p in r.get('Packages', [])}
        if not {'brace-expansion', 'shell-quote', 'svgo', 'undici'}.issubset(names):
            raise ValueError('Missing development dependency scan coverage')


def docker(*args, raw=False):
    p = subprocess.run(['docker', *args], capture_output=True, check=False, timeout=120)
    if p.returncode:
        raise ValueError('Docker operation failed; private command output withheld')
    return p.stdout if raw else json.loads(p.stdout)


def validate_local():
    revision = os.environ['GITHUB_SHA']
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('Invalid source revision')
    kind = os.environ['APP_KIND']
    image = docker('image', 'inspect', 'release-scan:' + revision)[0]
    validate_report(json.loads(Path('trivy-image.json').read_text()), image, kind)
    validate_dependencies(json.loads(Path('trivy-dependencies.json').read_text()), kind)
    if image['Config']['Labels'].get('org.opencontainers.image.revision') != revision:
        raise ValueError('Runtime source revision mismatch')
    tests = ['compat-token.json', 'compat-empty.json'] if kind == 'frp' else ['scripts/compatibility-result.json']
    for name in tests:
        result = json.loads(Path(name).read_text())
        if result.get('kind') != kind or result.get('passed') is not True:
            raise ValueError('Missing successful compatibility evidence')
        required = ['TCP', 'UDP', 'STCP'] if kind == 'frp' else ['SOCKS5_TCP', 'SOCKS5_UDP']
        if not all(result.get(key) is True for key in required):
            raise ValueError('Incomplete protocol compatibility evidence')
    return image


def config_digest(image):
    # Docker's image ID may identify an OCI index on containerd-backed engines.
    # The exact config bytes from the validated image archive work on both stores.
    archive = docker('image', 'save', image['Id'], raw=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:*') as package:
        manifest = json.load(package.extractfile('manifest.json'))
        if len(manifest) != 1:
            raise ValueError('Expected one validated image')
        data = package.extractfile(manifest[0]['Config']).read()
    config = json.loads(data)
    if config['architecture'] != 'amd64' or config['rootfs']['diff_ids'] != image['RootFS']['Layers']:
        raise ValueError('Exported image differs from validated runtime')
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def published_config(reference):
    manifest = docker('buildx', 'imagetools', 'inspect', reference, '--raw')
    if 'manifests' in manifest:
        children = [m for m in manifest['manifests'] if m.get('platform', {}).get('architecture') == 'amd64' and m.get('platform', {}).get('os') == 'linux']
        if len(children) != 1:
            raise ValueError('Published platform does not match release')
        manifest = docker('buildx', 'imagetools', 'inspect', reference.rpartition('/')[0] + '/' + reference.rpartition('/')[2].split(':')[0].split('@')[0] + '@' + children[0]['digest'], '--raw')
    return manifest['config']['digest']


def export_candidate():
    image = validate_local()
    archive = Path('validated-image.tar.gz')
    with archive.open('wb') as destination:
        with gzip.GzipFile(fileobj=destination, mode='wb', compresslevel=1) as compressed:
            process = subprocess.Popen(['docker', 'image', 'save', image['Id']], stdout=subprocess.PIPE)
            shutil.copyfileobj(process.stdout, compressed)
            if process.wait(timeout=120):
                raise ValueError('Validated image archive export failed')
    reports = ['trivy-image.json', 'trivy-dependencies.json']
    candidate = {'source_commit': os.environ['GITHUB_SHA'], 'image_id': image['Id'],
                 'config_digest': config_digest(image), 'platform': 'linux/amd64',
                 'version': image['Config']['Labels']['org.opencontainers.image.version'],
                 'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                 'reports': {name: hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in reports}}
    Path('candidate.json').write_text(json.dumps(candidate, indent=2))
    print('Validated image archive and scan evidence exported')


def seal_candidate():
    certificate = os.environ.get('IMAGE_ARCHIVE_RECIPIENT', '')
    if 'BEGIN CERTIFICATE' not in certificate:
        raise ValueError('A public recovery recipient certificate is required')
    recipient = Path('archive-recipient.pem')
    recipient.write_text(certificate)
    archive = Path('validated-image.tar.gz')
    metadata = json.loads(Path('candidate.json').read_text())
    if hashlib.sha256(archive.read_bytes()).hexdigest() != metadata['archive_sha256']:
        raise ValueError('Candidate archive changed before encryption')
    encrypted = Path('validated-image.tar.gz.cms')
    subprocess.run(['openssl', 'cms', '-encrypt', '-aes-256-cbc', '-binary',
                    '-in', str(archive), '-out', str(encrypted), '-outform', 'DER',
                    '-recip', str(recipient), '-keyopt', 'rsa_padding_mode:oaep',
                    '-keyopt', 'rsa_oaep_md:sha256'], check=True, timeout=120)
    metadata['encrypted_archive_sha256'] = hashlib.sha256(encrypted.read_bytes()).hexdigest()
    Path('candidate.json').write_text(json.dumps(metadata, indent=2))
    print('Validated image archive encrypted to the recovery recipient')



def push_image(reference, expected):
    # Stream progress; GitHub masks the registry/repository secrets in its logs.
    # A verified manifest also allows a resumed upload or an exact archive mirror
    # to finish publication without waiting for a stalled duplicate layer upload.
    process = subprocess.Popen(['docker', 'push', reference])
    deadline = time.monotonic() + 1200
    finished_at = None
    try:
        while True:
            try:
                if published_config(reference) == expected:
                    return
            except (ValueError, subprocess.TimeoutExpired):
                pass
            if process.poll() is not None:
                if finished_at is None:
                    finished_at = time.monotonic()
                elif time.monotonic() - finished_at > 30:
                    raise ValueError('Image push ended before the validated manifest was available')
            if time.monotonic() > deadline:
                raise ValueError('Image publication exceeded its deadline')
            time.sleep(10)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def promote_stable():
    revision = os.environ['GITHUB_SHA']
    release = json.loads(Path('release.json').read_text())
    if release['source_commit'] != revision or release['platform'] != 'linux/amd64':
        raise ValueError('Stable channel source revision or platform mismatch')
    repository = os.environ['ACR_IMAGE']
    source = repository + '@' + release['digest']
    if published_config(source) != release['config_digest']:
        raise ValueError('Stable channel image differs from validated release')
    subprocess.run(['python3', 'scripts/check_private_image.py'], check=True,
                   env=dict(os.environ, IMAGE_REPOSITORY=repository, IMAGE_TAG='sha-' + revision))
    docker('buildx', 'imagetools', 'create', '--prefer-index=false', '--tag', repository + ':stable', source, raw=True)
    current = docker('buildx', 'imagetools', 'inspect', repository + ':stable', '--format', '{{json .Manifest}}')
    if current['digest'] != release['digest']:
        raise ValueError('Stable channel digest differs from validated commit release')
    release['channel'] = 'stable'
    Path('release.json').write_text(json.dumps(release, indent=2))
    print('Private stable channel promoted to ' + release['digest'])


def publish(repository=None, evidence_path='release.json'):
    image = validate_local()
    revision = os.environ['GITHUB_SHA']
    repository = repository or os.environ['ACR_IMAGE']
    expected = config_digest(image)
    reference = repository + ':sha-' + revision
    existing = subprocess.run(['docker', 'buildx', 'imagetools', 'inspect', reference, '--raw'], capture_output=True, text=True, timeout=120)
    if existing.returncode == 0:
        if published_config(reference) != expected:
            raise ValueError('Immutable commit tag already points to a different image')
    else:
        if not any(message in existing.stderr.lower() for message in ('manifest unknown', 'not found', 'no such manifest')):
            raise ValueError('Could not verify commit tag availability; publication blocked')
        docker('tag', image['Id'], reference, raw=True)
        push_image(reference, expected)
    if published_config(reference) != expected:
        raise ValueError('Published runtime differs from scanned image')
    descriptor = docker('buildx', 'imagetools', 'inspect', reference, '--format', '{{json .Manifest}}')
    digest = descriptor['digest']
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise ValueError('Invalid published digest')
    reports = ['trivy-image.json', 'trivy-dependencies.json']
    release = {'source_commit': revision, 'digest': digest, 'config_digest': expected, 'image_id': image['Id'], 'app': os.environ['APP_KIND'], 'version': image['Config']['Labels']['org.opencontainers.image.version'], 'platform': 'linux/amd64', 'reports': {name: hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in reports}}
    Path(evidence_path).write_text(json.dumps(release, indent=2))
    text = 'Validated release.\nCommit: ' + revision + '\nDigest: ' + digest + '\n'
    print(text)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as output:
            output.write(text)
    return release


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['validate', 'export', 'seal', 'publish', 'promote'])
    args = parser.parse_args()
    if args.command == 'export':
        export_candidate()
    elif args.command == 'seal':
        seal_candidate()
    elif args.command == 'promote':
        promote_stable()
    elif args.command == 'publish':
        publish()
    else:
        validate_local()
        print('Image, dependency scans and protocol compatibility checks passed')

"""Publish the validated runtime to GHCR without any private registry credentials."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import release_security as gate


def restore_candidate():
    candidate = json.loads(Path('candidate.json').read_text())
    if candidate['source_commit'] != os.environ['GITHUB_SHA']:
        raise ValueError('Candidate source revision mismatch')
    with Path('validated-image.tar.gz').open('rb') as archive:
        checksum = hashlib.sha256()
        for chunk in iter(lambda: archive.read(1024 * 1024), b''):
            checksum.update(chunk)
        digest = checksum.hexdigest()
        if digest != candidate['archive_sha256']:
            raise ValueError('Candidate archive checksum mismatch')
        archive.seek(0)
        subprocess.run(['docker', 'load'], stdin=archive, check=True, timeout=120)
    gate.docker('tag', candidate['image_id'], os.environ['CANDIDATE_IMAGE'], raw=True)
    image = gate.validate_local()
    if gate.config_digest(image) != candidate['config_digest']:
        raise ValueError('Restored image config mismatch')


def publish():
    repository = 'ghcr.io/' + os.environ['GITHUB_REPOSITORY'].lower()
    if not re.fullmatch(r'ghcr\.io/[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9_.-]*', repository):
        raise ValueError('Invalid public repository')
    restore_candidate()
    release = gate.publish(repository=repository, evidence_path='public-release.json')
    source = repository + '@' + release['digest']
    # Copy the verified manifest, preserving the exact scanned runtime bytes.
    gate.docker('buildx', 'imagetools', 'create', '--prefer-index=false',
                '--tag', repository + ':stable', '--tag', repository + ':latest',
                source, raw=True)
    for tag in ('stable', 'latest'):
        current = gate.docker('buildx', 'imagetools', 'inspect', repository + ':' + tag,
                              '--format', '{{json .Manifest}}')
        if current['digest'] != release['digest']:
            raise ValueError('Public channel digest differs from validated release')
    release.update(repository=repository, channels=['stable', 'latest'])
    Path('public-release.json').write_text(json.dumps(release, indent=2))
    print('Published validated GHCR image: ' + source)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--restore-only', action='store_true')
    args = parser.parse_args()
    if args.restore_only:
        restore_candidate()
    else:
        publish()

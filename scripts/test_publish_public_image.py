import hashlib
import io
import json
import os
import unittest
from unittest.mock import patch

import publish_public_image as public


class PublicImageTests(unittest.TestCase):
    def test_wrong_revision_blocks_image_load(self):
        with patch.dict(os.environ, GITHUB_SHA='a' * 40), \
             patch.object(public.Path, 'read_text', return_value=json.dumps({'source_commit': 'b' * 40})), \
             patch.object(public.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'revision'):
                public.restore_candidate()
            run.assert_not_called()

    def test_tampered_archive_blocks_image_load(self):
        candidate = {'source_commit': 'a' * 40, 'archive_sha256': hashlib.sha256(b'approved').hexdigest()}
        with patch.dict(os.environ, GITHUB_SHA='a' * 40), \
             patch.object(public.Path, 'read_text', return_value=json.dumps(candidate)), \
             patch.object(public.Path, 'open', return_value=io.BytesIO(b'changed')), \
             patch.object(public.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'checksum'):
                public.restore_candidate()
            run.assert_not_called()

    def test_failed_restore_never_publishes(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY='cex-trader/frp-docker'), \
             patch.object(public, 'restore_candidate', side_effect=ValueError('Invalid evidence')), \
             patch.object(public.gate, 'publish') as publish:
            with self.assertRaises(ValueError):
                public.publish()
            publish.assert_not_called()

    def test_public_repository_and_evidence_are_separate_from_acr(self):
        release = {'digest': 'sha256:validated'}
        with patch.dict(os.environ, GITHUB_REPOSITORY='CEX-Trader/frp-docker', ACR_IMAGE='private.invalid/ns/frp'), \
             patch.object(public, 'restore_candidate'), \
             patch.object(public.gate, 'publish', return_value=release) as publish, \
             patch.object(public.gate, 'docker', return_value={'digest': 'sha256:validated'}), \
             patch.object(public.Path, 'write_text') as write:
            public.publish()
            publish.assert_called_once_with(repository='ghcr.io/cex-trader/frp-docker', evidence_path='public-release.json')
            self.assertEqual(json.loads(write.call_args.args[0])['channels'], ['stable', 'latest'])

    def test_wrong_channel_digest_fails_release(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY='cex-trader/frp-docker'), \
             patch.object(public, 'restore_candidate'), \
             patch.object(public.gate, 'publish', return_value={'digest': 'sha256:validated'}), \
             patch.object(public.gate, 'docker', return_value={'digest': 'sha256:wrong'}):
            with self.assertRaisesRegex(ValueError, 'digest'):
                public.publish()

import copy
import unittest
from unittest.mock import patch
import release_security as gate

class ReleaseGateTests(unittest.TestCase):
 def setUp(self):
  self.image={'Id':'sha256:validated','Architecture':'amd64','Os':'linux'}
  self.report={'SchemaVersion':2,'Metadata':{'ImageID':'sha256:validated'},'Results':[{'Class':'os-pkgs','Packages':[{'Name':'libssl3','Version':'3.5.9-r1'}]},{'Type':'gobinary','Packages':[{'Name':'github.com/go-jose/go-jose/v4','Version':'v4.1.9'}]}]}
 def test_complete_patched_scan_passes(self):
  self.assertEqual(gate.validate_report(self.report,self.image,'frp'),'sha256:validated')
 def test_unversioned_main_module_does_not_hide_patched_dependencies(self):
  self.report['Results'][1]['Packages'].append({'Name':'github.com/fatedier/frp'})
  gate.validate_report(self.report,self.image,'frp')
 def test_unfixed_high_blocks(self):
  self.report['Results'][0]['Vulnerabilities']=[{'Severity':'HIGH','FixedVersion':''}]
  with self.assertRaises(ValueError): gate.validate_report(self.report,self.image,'frp')
 def test_different_image_blocks(self):
  self.report['Metadata']['ImageID']='sha256:other'
  with self.assertRaises(ValueError): gate.validate_report(self.report,self.image,'frp')
 def test_os_only_scan_blocks(self):
  self.report['Results']=self.report['Results'][:1]
  with self.assertRaises(ValueError): gate.validate_report(self.report,self.image,'frp')
 def test_missing_patch_blocks(self):
  self.report['Results'][1]['Packages'][0]['Version']='v4.1.4'
  with self.assertRaises(ValueError): gate.validate_report(self.report,self.image,'frp')
 def test_all_three_hickory_patches_required(self):
  self.report['Results'][1]={'Type':'rustbinary','Packages':[{'Name':n,'Version':'0.26.2'} for n in ('hickory-net','hickory-proto','hickory-resolver')]}
  gate.validate_report(self.report,self.image,'sslocal')
  self.report['Results'][1]['Packages'][0]['Version']='0.26.1'
  with self.assertRaises(ValueError): gate.validate_report(self.report,self.image,'sslocal')
 def test_absent_lockfile_coverage_blocks(self):
  with self.assertRaises(ValueError): gate.validate_dependencies({'SchemaVersion':2,'Results':[]},'frp')
 def test_production_only_lockfile_scan_blocks(self):
  with self.assertRaises(ValueError):
   gate.validate_dependencies({'SchemaVersion':2,'Results':[{'Type':'npm','Packages':[{'Name':'vue','Version':'3.5.42'}]}]},'frp')
 def test_development_lockfile_coverage_passes(self):
  gate.validate_dependencies({'SchemaVersion':2,'Results':[{'Type':'npm','Packages':[{'Name':n,'Version':'patched'} for n in ('brace-expansion','shell-quote','svgo','undici')]}]},'frp')
 def test_wrong_platform_blocks(self):
  self.image['Architecture']='arm64'
  with self.assertRaises(ValueError): gate.validate_report(self.report,self.image,'frp')
 def test_published_digest_is_actual_config(self):
  with patch.object(gate,'docker',return_value={'config':{'digest':'sha256:actual'}}):
   self.assertEqual(gate.published_config('repo:sha-abcd'),'sha256:actual')

if __name__=='__main__': unittest.main()

class StableChannelTests(unittest.TestCase):
 def test_revision_mismatch_blocks_promotion(self):
  import json,os
  with patch.dict(os.environ,{'GITHUB_SHA':'a'*40}), patch.object(gate.Path,'read_text',return_value=json.dumps({'source_commit':'b'*40,'platform':'linux/amd64'})), patch.object(gate,'docker') as docker:
   with self.assertRaises(ValueError):gate.promote_stable()
   docker.assert_not_called()
 def test_unvalidated_remote_config_blocks_promotion(self):
  import json,os
  release={'source_commit':'a'*40,'platform':'linux/amd64','digest':'sha256:approved','config_digest':'sha256:expected'}
  with patch.dict(os.environ,{'GITHUB_SHA':'a'*40,'ACR_IMAGE':'registry.invalid/private/frp'}), patch.object(gate.Path,'read_text',return_value=json.dumps(release)), patch.object(gate,'published_config',return_value='sha256:other'), patch.object(gate,'docker') as docker:
   with self.assertRaises(ValueError):gate.promote_stable()
   docker.assert_not_called()
 def test_verified_manifest_completes_a_duplicate_upload(self):
  process=__import__('unittest').mock.Mock();process.poll.return_value=None
  with patch.object(gate.subprocess,'Popen',return_value=process),patch.object(gate,'published_config',return_value='sha256:expected'):
   gate.push_image('registry.invalid/private/frp:sha-test','sha256:expected')
   process.terminate.assert_called_once()

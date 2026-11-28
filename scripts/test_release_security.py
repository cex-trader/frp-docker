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

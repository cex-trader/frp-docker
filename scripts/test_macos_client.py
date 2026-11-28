import configparser
import unittest
import macos_client as client

TEXT = '[common]\nserver_addr = example.invalid\nserver_port = 7000\ntoken = synthetic-token\n[ssh-visitor]\ntype = stcp\nrole = visitor\nserver_name = ssh-test\nsk = synthetic-secret\nbind_addr = 127.0.0.1\nbind_port = 6002\n'

class MacVisitorTests(unittest.TestCase):
 def test_preserves_authentication_while_binding_inside_container(self):
  output, ports = client.render_config(TEXT)
  c = configparser.ConfigParser();c.read_string(output)
  self.assertEqual(c['common']['token'], 'synthetic-token')
  self.assertEqual(c['ssh-visitor']['sk'], 'synthetic-secret')
  self.assertEqual(c['ssh-visitor']['bind_addr'], '0.0.0.0')
  self.assertEqual(ports, [{'port':6002,'prefix':'SSH-'}])
 def test_rejects_duplicate_ports(self):
  with self.assertRaises(ValueError):client.render_config(TEXT+'[other-visitor]'+TEXT.split('[ssh-visitor]',1)[1])
 def test_rejects_missing_global_token(self):
  with self.assertRaises(ValueError):client.render_config(TEXT.replace('token = synthetic-token\n',''))
 def test_rejects_publisher_config_in_bridge_mode(self):
  with self.assertRaises(ValueError):client.render_config(TEXT.replace('role = visitor','role = server'))

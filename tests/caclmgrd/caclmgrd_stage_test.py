import os
import sys

from swsscommon import swsscommon
from parameterized import parameterized
from sonic_py_common.general import load_module_from_source
from unittest import TestCase, mock
from pyfakefs.fake_filesystem_unittest import patchfs

from .test_stage_vectors import CACLMGRD_STAGE_TEST_VECTOR
from tests.common.mock_configdb import MockConfigDb


DBCONFIG_PATH = '/var/run/redis/sonic-db/database_config.json'


class TestCaclmgrdAclTableStage(TestCase):
    """
        Test caclmgrd ACL_TABLE stage handling (ingress/egress)
    """
    def setUp(self):
        swsscommon.ConfigDBConnector = MockConfigDb
        test_path = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        modules_path = os.path.dirname(test_path)
        scripts_path = os.path.join(modules_path, "scripts")
        sys.path.insert(0, modules_path)
        caclmgrd_path = os.path.join(scripts_path, 'caclmgrd')
        self.caclmgrd = load_module_from_source('caclmgrd', caclmgrd_path)

    @parameterized.expand(CACLMGRD_STAGE_TEST_VECTOR)
    @patchfs
    def test_caclmgrd_acl_table_stage(self, test_name, test_data, fs):
        if not os.path.exists(DBCONFIG_PATH):
            fs.create_file(DBCONFIG_PATH) # fake database_config.json

        MockConfigDb.set_config_db(test_data["config_db"])
        self.caclmgrd.ControlPlaneAclManager.get_namespace_mgmt_ip = mock.MagicMock()
        self.caclmgrd.ControlPlaneAclManager.get_namespace_mgmt_ipv6 = mock.MagicMock()
        self.caclmgrd.ControlPlaneAclManager.generate_block_ip2me_traffic_iptables_commands = mock.MagicMock(return_value=[])
        self.caclmgrd.ControlPlaneAclManager.get_chain_list = mock.MagicMock(return_value=["INPUT", "FORWARD", "OUTPUT"])
        self.caclmgrd.ControlPlaneAclManager.get_chassis_midplane_interface_ip = mock.MagicMock(return_value='')
        caclmgrd_daemon = self.caclmgrd.ControlPlaneAclManager("caclmgrd")

        iptables_rules_ret, _ = caclmgrd_daemon.get_acl_rules_and_translate_to_iptables_commands('', MockConfigDb())
        iptables_rules_ret = [tuple(i) for i in iptables_rules_ret]
        expected = [tuple(i) for i in test_data["return"]]
        assert set(expected).issubset(set(iptables_rules_ret)), \
            "expected rules missing from result: {}".format(set(expected) - set(iptables_rules_ret))

        if test_data.get("expect_input_drop"):
            assert ('iptables', '-A', 'INPUT', '-j', 'DROP') in iptables_rules_ret, \
                "implicit INPUT DROP missing"
        if test_data.get("no_input_drop"):
            assert ('iptables', '-A', 'INPUT', '-j', 'DROP') not in iptables_rules_ret, \
                "unexpected implicit INPUT DROP"
            assert ('ip6tables', '-A', 'INPUT', '-j', 'DROP') not in iptables_rules_ret, \
                "unexpected implicit ip6tables INPUT DROP"
        for forbidden in test_data.get("forbid_substrings", []):
            for cmd in iptables_rules_ret:
                assert forbidden not in cmd, \
                    "forbidden substring '{}' found in command {}".format(forbidden, cmd)

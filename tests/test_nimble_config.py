"""Regression coverage for early Keypad Touch MTU requests (issue #47)."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

import esphome.config_validation as cv


component = Path(__file__).resolve().parents[1] / "components/switchbot_keypad_bridge"
spec = importlib.util.spec_from_file_location(
    "switchbot_keypad_bridge", component / "__init__.py"
)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

DEFER = "CONFIG_BT_NIMBLE_DEFER_CONN_EVENTS_UNTIL_CONNECT"


class NimbleConfigurationTest(unittest.TestCase):
    def options(self, version):
        options = {}
        with (
            patch.object(bridge, "idf_version", return_value=cv.Version(*version)),
            patch.object(bridge, "add_idf_sdkconfig_option", options.__setitem__),
        ):
            bridge._configure_nimble()
        self.assertIs(options["CONFIG_BT_NIMBLE_ENABLED"], True)
        return options

    def test_early_att_requests_are_processed_on_affected_idf_releases(self):
        for version in [(5, 3, 6), (5, 4, 5), (5, 5, 6), (6, 0, 3), (6, 1, 1), (6, 2, 0)]:
            with self.subTest(version=version):
                self.assertIs(self.options(version)[DEFER], False)

    def test_older_idf_releases_do_not_receive_an_unknown_option(self):
        for version in [(5, 3, 5), (5, 4, 4), (5, 5, 5), (6, 0, 2), (6, 1, 0)]:
            with self.subTest(version=version):
                self.assertNotIn(DEFER, self.options(version))

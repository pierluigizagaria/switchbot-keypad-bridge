"""Configuration checks for the issue #47 diagnostic builds."""

import importlib.util
from pathlib import Path
import unittest

import esphome.config_validation as cv


component = Path(__file__).resolve().parents[1] / "components/switchbot_keypad_bridge"
spec = importlib.util.spec_from_file_location("switchbot_keypad_bridge", component / "__init__.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class GattOrderTest(unittest.TestCase):
    def test_default_preserves_existing_layout(self):
        self.assertEqual(bridge.CONFIG_SCHEMA({})["gatt_order"], "tx_first")

    def test_explicit_layouts(self):
        for order in ("tx_first", "rx_first"):
            self.assertEqual(bridge.CONFIG_SCHEMA({"gatt_order": order})["gatt_order"], order)

    def test_invalid_layout(self):
        with self.assertRaises(cv.Invalid):
            bridge.CONFIG_SCHEMA({"gatt_order": "automatic"})

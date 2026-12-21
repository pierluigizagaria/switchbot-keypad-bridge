# Keypad Touch connection test for [issue #47](https://github.com/pierluigizagaria/switchbot-keypad-bridge/issues/47)

This experimental branch checks whether changing the order of the two BLE characteristics helps a paired keypad that connects and disconnects without delivering an action. Pairing, advertising, characteristic properties and command processing stay the same between variants. If your keypad never connects, please report that separately and skip this test.

## Before installing

Use an existing standalone test setup where an event cannot operate a door or trigger another unwanted action. Keep a copy of your working configuration and firmware. Leave the pairing intact. Disconnect BLE test apps and close the SwitchBot app. If you prefer to stay on your current firmware, report the connection and action counts from three normal uses instead.

## A → B → A

Replace only the bridge source in your ESPHome YAML. Keep your other components, board settings and bridge options. Merge these keys into your existing sections.

```yaml
external_components:
  - source:
      type: git
      url: https://github.com/pierluigizagaria/switchbot-keypad-bridge
      ref: codex/issue-47-gatt-test
    components: [switchbot_keypad_bridge]
    refresh: 0s

logger:
  level: DEBUG

switchbot_keypad_bridge:
  gatt_order: tx_first
```

1. **A** — Build and install with `tx_first`, the original order. Open ESPHome logs. Check for `GATT order=tx_first` and `lookup=0`. Try the same valid method three times, waiting until the keypad is idle each time.
2. **B** — Change only `gatt_order` to `rx_first`. Rebuild and install on the same board. Check that the RX value handle is now lower than TX. Repeat the three attempts.
3. **A again** — Return to `tx_first` and repeat to check whether the result follows the order across reboots. Skip this step if both variants failed identically.
4. Restore your original source and logger settings, remove `gatt_order`, and reinstall your normal firmware. No pairing reset is needed for this test.

## What to report

Please include the keypad model, hardware revision and BLE firmware if known, board, ESPHome version and whether the keypad was previously paired to a physical lock. Mark unavailable observations as unknown.

| Variant | RX / TX / CCCD handles | Connected | TX notify=1 | RX write | Action decoded |
|---|---|---|---|---|---|
| A | | /3 | /3 | /3 | /3 |
| B | | /3 | /3 | /3 | /3 |
| A again | | /3 | /3 | /3 | /3 |

Count attempts with each milestone, even if a single attempt has multiple writes. For one representative attempt per variant, copy only the lines beginning with `GATT order=` and `GATT conn=` after the log prefix. Please omit raw frames, full logs, addresses, account details, credentials and slot numbers.

The CCCD is the descriptor that enables TX notifications. A nonzero `lookup` means the bridge could not look up its handle. Report that value separately. The callbacks show changes to subscriptions and writes delivered to the bridge. They cannot tell us whether the keypad attempted a request that the BLE stack rejected.

If B alone consistently receives writes, that points to a layout dependency. The order and assigned handles change together, so this test cannot distinguish an order assumption from cached or fixed handles.

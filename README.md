<div align="center">

# 🔐 SwitchBot Keypad Bridge

**Use a SwitchBot Keypad locally, with or without a SwitchBot Lock.**

An ESP32 that impersonates a SwitchBot Lock over Bluetooth LE. A genuine keypad
links to it, and every PIN, fingerprint, NFC tag and face unlock becomes a
Home Assistant event — or, optionally, gets relayed to a real SwitchBot Lock
through the bridge. The keypad still thinks it is talking to a lock; you decide
whether that lock is virtual, physical, or both.

[![ESPHome](https://img.shields.io/badge/ESPHome-external__component-1d97d4?logo=esphome&logoColor=white)](https://esphome.io/)
[![ESP32](https://img.shields.io/badge/ESP32-ESP--IDF%20%2B%20NimBLE-e7352c?logo=espressif&logoColor=white)](https://www.espressif.com/)
[![Home Assistant](https://img.shields.io/badge/Home%20Assistant-events%20%26%20triggers-03a9f4?logo=homeassistant&logoColor=white)](https://www.home-assistant.io/)
[![Buy Me A Coffee](https://img.shields.io/badge/support-buy%20me%20a%20coffee-FFDD00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/pierluigizagaria)

<img src="docs/pairing.gif" alt="Linking a SwitchBot Keypad through the on-device wizard" width="320">

*The on-device setup wizard — no Python scripts, no BLE sniffing, no laptop.*

</div>

---

## ✨ Highlights

- 🔓 **No SwitchBot Lock required** — repurpose a keypad as a standalone, fully
  local door/access controller.
- 🔒 **Optional physical lock relay** — link a real SwitchBot Lock in the same
  wizard and the bridge forwards supported lock/unlock commands using the
  shared protocol key.
- 📟 **Two keypad protocol families** — ORIGINAL covers Keypad and Keypad
  Touch; VISION covers Keypad Vision and Vision Pro. CTR retains the existing
  model compatibility. GCM model coverage is documented under
  [Under the hood](#-under-the-hood).
- 🔐 **Opt-in AES-GCM** — standalone Touch actions can use GCM with checked
  short tags and bounded sessions. See the security limits below.
- 📲 **On-device setup wizard** — the ESP32 serves a small web page: sign in to
  your SwitchBot account, pick the keypad, optionally link the lock, done.
- 👤 **Knows who unlocked** — every unlock carries the method (`pin` /
  `fingerprint` / `nfc` / `face` / `palm`) and the credential slot, so you can act per user.
- 🔔 **Doorbell, no lock needed** — on Keypad Vision the doorbell button is
  enabled automatically during setup (the app normally hides it until a lock
  is bound) and each press fires its own Home Assistant event.
- 🔋 **Battery monitoring** — keypad and linked-lock battery levels, exposed
  as diagnostic sensors.
- 🔐 **Key material stays off YAML** — the keypad session key is generated on
  the ESP32; optional lock relay keys are fetched during setup and stored in
  NVS, never in your YAML or git.
- 🏠 **100% local after setup** — the cloud is contacted only by the wizard
  while setup runs. Day-to-day operation is pure BLE + ESPHome, no cloud
  round-trips.

## 🧠 How it works

A SwitchBot Keypad is not a dumb button matrix: it encrypts every command with
AES-CTR or, on supported firmware, AES-GCM. It talks to a device that
advertises like a SwitchBot Lock,
answers the lock GATT protocol, **and** carries a `B0:E9:FE` SwitchBot MAC.
The bridge plays that part end to end. The diagram shows the default CTR path:

```mermaid
sequenceDiagram
    participant K as 🔢 SwitchBot Keypad
    participant B as 📡 ESP32 Bridge
    participant L as 🔒 SwitchBot Lock<br/>(optional)
    participant HA as 🏠 Home Assistant

    Note over B: advertises as a SwitchBot Lock<br/>(spoofed B0:E9:FE MAC)
    K->>B: encrypted unlock frame (AES-CTR)
    B->>B: decrypt → method + credential slot
    B-->>K: encrypted lock-style ACK
    B->>HA: event: Unlock (fingerprint, slot 0)
    opt Physical lock linked
        B->>L: encrypted unlock command
        L-->>B: encrypted lock reply
    end
    HA->>HA: your automation runs 🎉
```

**Setup** is the only step that touches the cloud. The keypad ships encrypted
with a *communication key* that lives on SwitchBot's servers, not in the app, so
the wizard signs in to your account, fetches that key over HTTPS, re-encrypts
the pairing handshake, and injects a fresh AES-128 session key generated on the
ESP32. If you link a physical lock, the wizard uses the lock communication key
once, only in RAM, to install that same shared key into the lock, then verifies
the shared-key slot. From that moment, keypad events and optional lock relay
are local.

With `keypad_crypto_mode: gcm`, the bridge verifies the received tag prefix,
publishes each verified action immediately, as in CTR mode, and answers the
action and its state polls. Several credentials can follow one another on the
same BLE connection.

Curious about the details — MAC spoofing, NimBLE, key rotation? See
[Under the hood](#-under-the-hood).

## 🚀 Quick start

**You need:** an ESP32 and a SwitchBot Keypad already added to your SwitchBot
account. To enable physical relay, add a SwitchBot Lock to the same account and
keep it near the ESP32 during setup.

### 1. Create `secrets.yaml`

Copy `secrets.example.yaml` to `secrets.yaml` and fill in your details:

```yaml
wifi_ssid: "your_network_name"
wifi_password: "your_wifi_password"
ota_password: "a_strong_ota_password"
```

### 2. Flash the ESP32

```bash
pip install esphome
esphome run switchbot-keypad-bridge.yaml
```

To enable standalone GCM, add this option to the existing component
configuration before compiling:

```yaml
switchbot_keypad_bridge:
  keypad_crypto_mode: gcm
```

CTR remains the default. GCM uses the existing entities and callbacks.
The tested Touch announces CTR during provisioning even with the official
app; GCM applies to its subsequent action sessions.

### 3. Link the keypad

On first boot — with no keypad linked — the device opens its **setup wizard**
automatically. Open it in a browser at `http://<device-ip>/` (the IP is in the
boot log, or use Home Assistant's **Visit Device** link on the device page):

1. Sign in with your SwitchBot account.
2. Pick your keypad from the list.
3. Wait for the wizard to finish.

> The wizard recognises the keypad from its live BLE advertisement, so keep it
> powered and within ~2 m of the ESP32 — out-of-range devices won't be listed.

At this point the keypad's name appears on the **Keypad** sensor and key
presses arrive in Home Assistant as `Lock` / `Unlock` / `Doorbell` events.

### 4. Optional: link a physical lock

After keypad linking, the wizard unlocks the **Lock** tab. Pick a supported
SwitchBot Lock from the list and wait for the link job to verify the encrypted
BLE key. When it succeeds, the **Lock** sensor shows the linked lock name and
keypad protocol messages are forwarded to that physical lock by default.

Standalone mode still works with no linked lock: the bridge acknowledges the
keypad locally and keeps publishing Home Assistant events.

> **Re-linking** — to switch to a different keypad or lock, press the **Reset**
> button in Home Assistant. The device forgets the current keypad and lock,
> rotates its session key, and re-opens the setup wizard right away — no reboot.

To stream logs at any time:

```bash
esphome logs switchbot-keypad-bridge.yaml
```

## 👤 Knowing who unlocked the door

Every `on_unlock` trigger carries two values:

| Parameter | Type | Values |
|---|---|---|
| `method` | `std::string` | `"pin"`, `"fingerprint"`, `"nfc"`, `"face"`, `"palm"`, or `"unknown"` |
| `index` | `int` | Numeric ID of the credential slot |

`index` is the slot the SwitchBot app assigns when you add a credential — first
one gets `0`, the next `1`, and so on. Combined with `method`, it tells you
exactly who is at the door.

The cleanest pattern: forward both values to Home Assistant as a custom event
and build per-user automations there, without recompiling the firmware:

```yaml
switchbot_keypad_bridge:
  on_unlock:
    - homeassistant.event:
        event: esphome.switchbot_keypad_unlock
        data:
          method: !lambda 'return method;'
          index: !lambda 'return to_string(index);'
```

Then in Home Assistant, one automation per credential:

```yaml
alias: Welcome home — owner fingerprint
triggers:
  - trigger: event
    event_type: esphome.switchbot_keypad_unlock
conditions:
  - condition: template
    value_template: >
      {{ trigger.event.data.method == 'fingerprint' and
         trigger.event.data.index == '0' }}
actions:
  - action: notify.mobile_app
    data:
      message: Welcome home!
```

## 🔒 Physical lock relay

Physical lock relay requires `keypad_crypto_mode: ctr` (the default).
GCM supports standalone operation only. The wizard rejects
physical-lock linking in GCM mode. If a lock link is already stored, the
bridge warns and suspends GCM actions until Reset clears the link.
Reset also clears the keypad association, so pair the keypad again afterward.


If you also own a SwitchBot Lock, the bridge can stay in the middle instead of
being only a virtual lock. The setup wizard lists supported locks from the same
SwitchBot account, checks that the selected lock is nearby, provisions the
bridge's shared keypad/lock key into the lock, and verifies that shared slot
before saving it.

With a linked lock, side-effecting keypad command payloads are mirrored to the
physical lock. Home Assistant events and the keypad response are local and
immediate, so your automations keep seeing the same keypad actions while the
lock relay runs in the background.

The physical lock's encrypted reply is used only to log the relay outcome; it
is not forwarded back to the keypad. If the BLE exchange fails, the keypad has
already received its local lock-style response and the failure is reported in
the ESPHome logs.

```yaml
switchbot_keypad_bridge:
  linked_lock:
    name: "Lock"
```

Lock families: Lock, Lock Lite, Lock Pro, Lock Pro Wi-Fi, Lock Ultra, Lock Ultra
Max (experimental), Lock Vision and Lock Vision Pro. Keep the lock near the
ESP32 during setup. The wizard only enables linking for locks it can see over BLE.

## 🔔 Doorbell (Keypad Vision)

The official app hides the doorbell button until a SwitchBot Lock is bound to
your account, so the bridge enables it automatically at the end of keypad setup.
Each press fires the `on_doorbell` trigger and a `Doorbell` event:

```yaml
switchbot_keypad_bridge:
  on_doorbell:
    - homeassistant.event:
        event: esphome.switchbot_keypad_doorbell
```

> Vision family only — Original / Touch keypads have no doorbell button.

## Face and palm unlock rearming (Keypad Vision)

After an unlock, Keypad Vision's passive face and palm recognition needs to see
`LOCKED` again before it can scan again. The bridge rearms it automatically
after **20 seconds by default**, so subsequent face/palm unlocks can work
without pressing the keypad's Lock button. Configure this delay with
`rearm_after`, or set `rearm_after: 0s` and call
`switchbot_keypad_bridge.rearm` when your actual lock or garage door closes.

This action reports `LOCKED` on the keypad's **next state poll**. It does not
operate a physical lock, emit a `Lock` event, or trigger `on_lock`, even with
physical lock relay enabled. It is not a command to start a scan immediately.

### Automatic rearm delay

`rearm_after` controls when passive face/palm unlock can rearm on Keypad
Vision. The timer runs locally on the ESP32, with no dependency on HA:

```yaml
switchbot_keypad_bridge:
  id: keypad_bridge
  rearm_after: 20s
```

The default is `20s`, even when the option is omitted. Choose a different
duration to customize the delay, or `0s` to disable automatic rearming.
Every accepted unlock, regardless of method (face, palm, PIN, fingerprint,
or NFC), restarts the countdown; its purpose is to make passive face/palm
scanning available again. Explicit rearm or a keypad Lock command cancels it.
The timer survives BLE disconnects, but pairing reset or linking a new keypad
cancels it. Reboots start with the emulated lock in its usual locked state;
pending timers are not persisted. At expiry the bridge changes the state
reported on the next keypad poll, so scanning is not guaranteed to resume
at exactly the configured delay.

The timer does not know whether the door is open or the physical lock has
finished moving. Set `rearm_after: 0s` when rearming must follow confirmed
closure. Using a closure automation with the default timer does not prevent
the timer from rearming while the door is still open.

### Optional button

Uncomment this example to expose a button in Home Assistant. Pressing it
calls the same `switchbot_keypad_bridge.rearm` action:

```yaml
# Optional button to manually rearm face/palm unlock.
# button:
#   - platform: template
#     name: "Rearm keypad"
#     icon: mdi:lock-check
#     on_press:
#       - switchbot_keypad_bridge.rearm: keypad_bridge
```

Local ESPHome automations (including sensor or MQTT callbacks) can also call
`switchbot_keypad_bridge.rearm` directly.

To rearm only when your actual lock reports that it is locked, set
`rearm_after: 0s`, enable the button above, and use a Home Assistant automation:

```yaml
alias: Re-arm SwitchBot keypad when the door locks
triggers:
  - trigger: state
    entity_id: lock.front_door
    to: "locked"
actions:
  - action: button.press
    target:
      entity_id: button.switchbot_keypad_bridge_rearm_keypad
mode: single
```

Replace the example entity IDs with yours. For a garage door, use its confirmed
`closed` state instead. Choose the signal that means your installation is ready
for another unlock; a door contact being closed does not necessarily mean a
deadbolt is locked.

Building on the investigation in
[#14](https://github.com/pierluigizagaria/switchbot-keypad-bridge/issues/14),
the first pull request for locked-state synchronization was
[#29 by Antti](https://github.com/pierluigizagaria/switchbot-keypad-bridge/pull/29),
including documentation and an external-lock automation example, followed by
[#30 by dr-apple](https://github.com/pierluigizagaria/switchbot-keypad-bridge/pull/30).
Both contributions informed this shared action and configurable timer.

## 🔋 Battery sensors

The keypad and linked physical lock broadcast their battery levels in BLE
advertisements. Add either sensor and the bridge picks it up with a short
shared background scan (every 15 minutes by default). If a lock advert does
not include battery data, the value is left unchanged and retried at the next
scan interval:

```yaml
switchbot_keypad_bridge:
  keypad_battery_level:
    name: "Keypad Battery"
  lock_battery_level:
    name: "Lock Battery"
  battery_scan_interval: 15min
```

## ⚙️ Configuration reference

| Option | Type | Required | Description |
|---|---|---|---|
| `keypad_crypto_mode` | string | no | `ctr` (default) or `gcm`. GCM is opt-in and standalone only. See model coverage under Under the hood. |
| `keypad_action` | event | no | Standard ESPHome `event` entity for keypad actions. Surfaces in HA as `event.<device>_action` with `Lock` / `Unlock` / `Doorbell` event types. |
| `keypad` | text_sensor | no | Diagnostic text sensor whose state is the linked keypad name, or `Unlinked` when no keypad is linked. |
| `linked_lock` | text_sensor | no | Diagnostic text sensor whose state is the linked physical lock name, or `Unlinked` when relay mode is inactive. |
| `keypad_battery_level` | sensor | no | Battery percentage of the linked keypad, read from its BLE advertisement (Diagnostic category). |
| `lock_battery_level` | sensor | no | Battery percentage of the linked physical lock, read from its BLE advertisement (Diagnostic category). |
| `battery_scan_interval` | time | no | How often the bridge refreshes keypad and lock battery sensors with the shared advertisement scan. Default `15min`. |
| `rearm_after` | time | no | Delay before rearming Keypad Vision's passive face/palm unlock after the latest accepted unlock. Default `20s`; `0s` disables the timer. Does not track actual door/lock state. |
| `reset_button` | button | no | Button that forgets the linked keypad and lock, rotates the session key and re-opens the setup wizard (no reboot). |
| `on_lock` | automation | no | Triggered on every `lock` command. |
| `on_unlock` | automation | no | Triggered on every `unlock` command — parameters `(std::string method, int index)`. |
| `on_doorbell` | automation | no | Triggered on every doorbell press (Keypad Vision). No parameters. |

Automation action: `switchbot_keypad_bridge.rearm: <bridge_id>` (or
`switchbot_keypad_bridge.rearm: {id: <bridge_id>}`) reports the emulated lock
as locked and cancels pending automatic rearm. No button entity is required.

## 🔬 Under the hood

- **Model detection over BLE** — the wizard identifies the keypad model from
  its live advertisement (pySwitchbot-style) and adapts the pairing protocol
  accordingly, so even a future model links fine as long as it speaks one of
  the two protocol families (*Original* or *Vision*).
- **MAC spoofing** — at boot the bridge rewrites its BLE address into
  SwitchBot's OUI (`B0:E9:FE:xx:xx:xx`), preserving the chip-unique last three
  bytes. The Keypad Vision filters scan results on this prefix and would
  otherwise ignore the bridge.
- **NimBLE, not the ESPHome BLE stack** — the component drives NimBLE directly
  (via the `esp-nimble-cpp` managed component) and uses the mbed-TLS PSA Crypto
  API that already ships with ESP-IDF. No extra Python or C++ dependencies —
  but it cannot coexist with ESPHome's own BLE stack (`esp32_ble`,
  `esp32_ble_tracker`, `esp32_improv`, …).
- **Physical lock relay** — the wizard recognises supported SwitchBot Lock
  models from the cloud device type, uses the lock communication key only as a
  transient setup key to provision the shared keypad/lock key, then verifies
  that shared slot. Each relayed command opens a short BLE connection and
  disconnects again using the shared key.
- **Session ownership** — CTR keeps its existing `LockSession` behavior.
  GCM uses `GcmSession`, bound to one BLE connection with a fresh random
  96-bit nonce, verified request counters and cached duplicate responses.
  Following credentials on that connection continue the same counter.
- **GCM compatibility** — AES-GCM support has been tested on a SwitchBot
  Keypad Touch running firmware 3.1, using an ESP32-C3 in standalone mode.
  Verified operations include fingerprints, PIN, NFC, Lock, repeated
  operations, restart, association persistence and reassociation.
  GCM compatibility with other keypad models, including Keypad, Keypad Vision
  and Vision Pro, and other firmware versions has not been verified.
  Community testing and feedback are welcome. ORIGINAL and VISION retain
  their existing pairing families and known slot identifiers. VISION logs a
  warning in GCM mode. Cryptographic negotiation alone does not establish
  application compatibility; face, palm and doorbell behavior require
  verification on the corresponding hardware.
- **Key hygiene** — reset rotates the shared keypad/lock session key and clears
  the linked lock record, so a previously linked keypad can no longer command
  the bridge.

## Security limits

### Common limits

The bridge does not require authenticated BLE pairing. Setup and stored keys
therefore need the same care as other access-control credentials. Review
ESPHome API encryption, OTA protection, network access and physical access
to the ESP32. Successful hardware operation establishes functional
compatibility; security equivalence with native devices has not been proven.

### CTR limits

The keypad protocol uses AES-CTR without a message authentication tag. CTR
encryption does not prove who sent a command or detect deliberate changes to
its ciphertext. The bridge does not currently require authenticated BLE
pairing. An attacker able to capture and submit frames under a still-valid IV
can forge a previously unseen command; action deduplication cannot prevent
that. Requiring authenticated BLE would need compatibility testing with the
keypad, and adding a tag only on the bridge would not change the keypad's
protocol. Treat these limits as part of the threat model when using the bridge
to control physical access.

The bridge accepts only supported commands and unlock methods (PIN, NFC,
fingerprint, face and palm). Unsupported frames are dropped and never relayed
to a physical lock. For each IV, it remembers LOCK and every accepted
method/credential-byte pair until that IV is discarded, including across
ordinary BLE reconnects. The history has fixed memory use and never evicts an
earlier action. Changing ignored trailing bytes or the payload length cannot
make a repeated decoded action execute again.

Consequently, a second legitimate identical action in the same IV is also
dropped: the protocol provides no authenticated per-command counter to tell
it apart from a replay. Adopting a new IV permits the action again. State polls
and doorbell presses may repeat. Vision's one-action predecessor hand-off
remains bounded by protocol events and is revoked at a transport boundary.

Host-side regression tests cover the action history, altered payloads,
unsupported commands and IV hand-off boundaries:

```sh
sh tests/run_lock_session_tests.sh
```

### GCM limits

The observed native protocol transmits only a **16-bit authentication tag
prefix**. The bridge verifies that prefix before accepting a request.
This provides limited forgery resistance, far below a full-length GCM tag.
The native exchange also uses the same key and nonce for a request and its
reply, contrary to GCM's nonce-uniqueness requirement for distinct messages.
This implementation reproduces that behavior for interoperability; selecting
AES-GCM alone does not establish strong security.

Each GCM connection gets a fresh random nonce. New commands advance the
counter. The most recent exact duplicate receives the cached ciphertext;
stale commands, invalid tags and unsupported messages invalidate the session.

The keypad keeps its connection open for a few seconds after an event. For a
following credential it sends a new opening, ignores the nonce in the reply
and continues the running counter, so the bridge answers with that counter's
next unused value. A connection can carry any number of actions, each with up
to sixteen polls. The session expires ten seconds after the connection starts
or after its last verified action; polls and openings do not extend it. At
most three sessions may be rejected per sixty seconds. These RAM-based limits
can also deny service to legitimate users.

Each verified action is published once, before the reply, on the strength of
its own 16-bit tag. Publication does not prove that the keypad accepted the
reply. Some mechanical telemetry fields retain
representative native values. GCM handles Lock, PIN, NFC and
fingerprint actions. A device that negotiates GCM during provisioning
requires further implementation and testing.

GCM and CTR host session tests use simulated cryptographic functions to
exercise session ownership, slot binding, duplicates, stale requests,
timeouts, following credentials and exactly-once publication. They do not
execute the ESP-IDF AES backend. Python configuration checks require ESPHome.

```sh
sh tests/run_gcm_session_tests.sh
sh tests/run_lock_session_tests.sh
sh tests/run_keypad_state_tests.sh
python -m unittest discover -s tests -p 'test_*.py'
```

To reproduce the hardware checks on the verified setup, check successful
keypad indication and one matching HA event for registered fingerprints,
PIN, NFC and Lock, including repeated operations. Restart the bridge and
check that the saved association still works. Exercise Reset and associate
the keypad again. Contributors can also use idle periods to check session
expiry. If a physical-lock link is stored, confirm the configuration warning
and suppressed GCM actions until links are reset. Shared keys and device
identity retain their original preference records across ordinary upgrades.

## ❓ FAQ

<details>
<summary><b>Why do I have to sign in with my SwitchBot account?</b></summary>

The keypad encrypts its pairing handshake with a *communication key* that is
issued and stored by SwitchBot's servers — it is not in the app and cannot be
read from the keypad itself. The wizard signs in from the ESP32, fetches that
key over HTTPS, and uses it once to complete the keypad handshake. If you link
a physical lock, the lock communication key is used once as a setup key to
install the bridge's shared key into the lock. Relay uses that shared
key/slot, not the lock's cloud communication key.
</details>

<details>
<summary><b>Is anything cloud-dependent after setup?</b></summary>

No. Unlock events, the doorbell, keypad battery readings and linked-lock relay
all run over local BLE, then over the native API between the ESP32 and Home
Assistant. The cloud is only used by the setup wizard.
</details>

<details>
<summary><b>Do I still need a SwitchBot Lock?</b></summary>

No. Standalone mode is still the default: the bridge acts as the lock, publishes
Home Assistant events, and acknowledges the keypad locally. Linking a real lock
is optional and only needed if you want the keypad to operate that physical
lock directly.
</details>

<details>
<summary><b>Which physical locks can be linked?</b></summary>

The wizard recognises Lock, Lock Lite, Lock Pro, Lock Pro Wi-Fi, Lock Ultra,
Lock Ultra Max (experimental), Lock Vision and Lock Vision Pro in your SwitchBot
account. It can identify a nearby Lock Ultra Max over BLE if the account returns
an unrecognised model code. Lock Ultra Max still needs an end-to-end test with a
physical lock and keypad.
</details>

<details>
<summary><b>Home Assistant shows a different MAC than the boot log — which is right?</b></summary>

Both. Home Assistant shows the Wi-Fi MAC; the boot log
(`Ready. Advertising on …`) shows the BLE address, which the bridge spoofs
into SwitchBot's `B0:E9:FE` OUI so the keypad will accept it.
</details>

<details>
<summary><b>My keypad doesn't show up in the wizard.</b></summary>

The wizard only lists devices it can *see* over BLE. Make sure the keypad is
powered, within ~2 m of the ESP32, and added to the SwitchBot account you
signed in with.
</details>

<details>
<summary><b>ESPHome refuses to compile with <code>esp32_ble</code> / <code>esp32_ble_tracker</code> in my config.</b></summary>

That's intentional. The bridge drives NimBLE directly and cannot share the
radio with ESPHome's BLE stack, so config validation fails fast instead of
producing a firmware that breaks at runtime. Remove the conflicting components
(including `esp32_improv`).
</details>

## ☕ Support

If this project saved you the cost of a SwitchBot Lock, made your existing lock
more useful, or just made your day, consider buying me a coffee. It's a great
way to say thanks and keep the work going.

<p align="center">
  <a href="https://buymeacoffee.com/pierluigizagaria">
    <img src="https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20coffee&emoji=&slug=pierluigizagaria&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" alt="Buy Me A Coffee">
  </a>
</p>

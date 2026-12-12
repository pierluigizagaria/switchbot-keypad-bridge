#include "gcm_session.h"

#include <cstring>
#include <esp_random.h>
#include <mbedtls/platform_util.h>
#include "aes_ctr.h"

namespace esphome {
namespace switchbot_keypad_bridge {
namespace {
bool increment(std::array<uint8_t, 12> &nonce) {
  for (int i = 11; i >= 0; --i) {
    if (++nonce[static_cast<size_t>(i)] != 0) return true;
  }
  return false;
}
}  // namespace

void GcmSession::reset() {
  this->connected_ = false;
  this->stage_ = Stage::HANDSHAKE;
  this->polls_ = 0;
  this->slot_ = 0;
  this->command_ = {};
  this->last_action_lock_ = false;
  this->last_request_.clear();
  this->response_.clear();
  this->nonce_.fill(0);
}

void GcmSession::begin(uint16_t connection, uint32_t now) {
  if (this->connected_) return;
  this->reset();
  this->connected_ = true;
  this->connection_ = connection;
  this->started_ = now;
}

void GcmSession::reject(uint32_t now) {
  this->stage_ = Stage::REJECTED;
  if (this->failures_ == 0) this->failures_since_ = now;
  if (this->failures_ < FAILURE_LIMIT) ++this->failures_;
}

bool GcmSession::process(const std::string &frame, uint16_t connection, uint32_t now,
                         const std::array<uint8_t, 16> &key, bool locked) {
  this->command_ = {};
  if (this->failures_ && now - this->failures_since_ >= FAILURE_WINDOW_MS) this->failures_ = 0;
  if (!this->connected_ || connection != this->connection_ ||
      now - this->started_ >= TIMEOUT_MS || this->stage_ == Stage::REJECTED) return false;
  if (this->failures_ >= FAILURE_LIMIT) {
    this->stage_ = Stage::REJECTED;
    return false;
  }
  const auto *wire = reinterpret_cast<const uint8_t *>(frame.data());
  const uint8_t opening[] = {0x57, 0, 0, 0, 0x0F, 0x21, 0x03};
  if (frame.size() == 8 && std::memcmp(wire, opening, sizeof(opening)) == 0) {
    // The project has two protocol families. Accept both known slots;
    // application commands on untested models still need community testing.
    if ((wire[7] != 0x88 && wire[7] != 0xC6) ||
        (this->stage_ != Stage::HANDSHAKE && wire[7] != this->slot_)) {
      this->reject(now);
      return false;
    }
    if (this->stage_ == Stage::HANDSHAKE) {
      this->slot_ = wire[7];
      esp_fill_random(this->nonce_.data(), this->nonce_.size());
      this->stage_ = Stage::ACTION;
    }
    // The Touch reopens the exchange for each following credential on the same
    // connection, but ignores the nonce in this reply and continues the running
    // counter. Offer that counter's next unused value so both sides agree.
    uint8_t reply[20] = {0x01, 0, 0x01, 0};
    std::memcpy(reply + 4, this->nonce_.data(), this->nonce_.size());
    this->response_.assign(reinterpret_cast<const char *>(reply), sizeof(reply));
    // The opening is now the last frame; older ones are no longer duplicates.
    this->last_request_.clear();
    return true;
  }
  if (this->stage_ == Stage::HANDSHAKE || frame.size() < 4 || wire[0] != 0x57 || wire[1] != this->slot_) {
    this->reject(now);
    return false;
  }
  if (frame == this->last_request_) return true;
  // Actions may follow one another; a poll needs an action to report on.
  const bool is_action = frame.size() == 12;
  if (!is_action && (frame.size() != 8 || this->stage_ == Stage::ACTION ||
                     this->polls_ >= POLL_LIMIT)) {
    this->reject(now);
    return false;
  }
  const uint8_t prefix[2] = {wire[2], wire[3]};
  uint8_t plain[8]{};
  const size_t length = frame.size() - 4;
  if (!aes_gcm_decrypt_verify_prefix(key.data(), this->nonce_.data(), wire + 4, plain, length, prefix)) {
    this->reject(now);
    return false;
  }
  const auto command = decode_lock_command(plain, length);
  mbedtls_platform_zeroize(plain, sizeof(plain));
  const bool unlock = command.type == CommandType::UNLOCK &&
      (command.method == UnlockMethod::FINGERPRINT || command.method == UnlockMethod::PIN ||
       command.method == UnlockMethod::NFC);
  if ((is_action && command.type != CommandType::LOCK && !unlock) ||
      (!is_action && command.type != CommandType::STATE_POLL)) {
    this->reject(now);
    return false;
  }
  auto next = this->nonce_;
  if (!increment(next)) {
    this->reject(now);
    return false;
  }
  const bool lock = is_action ? command.type == CommandType::LOCK : this->last_action_lock_;
  // Native action/state fields from verified captures. Mechanical telemetry
  // fields and byte 1 of the action ACK retain representative values.
  const uint8_t ack[] = {static_cast<uint8_t>(lock ? (locked ? 0x86 : 0x96) : 0x9E), 0xA4, 0x7F, 0x7F, 0};
  uint8_t state[] = {0x94, 0x08, 0x86, 0x56, 0, 0, 0, 0, 0x40, 0x09, 0x05, 0, 0, 0};
  if (lock) {
    state[0] = 0x86;
    state[8] = 0;
    state[9] = 0x7C;
    state[10] = 0x08;
  }
  const auto *body = is_action ? ack : state;
  const size_t body_size = is_action ? sizeof(ack) : sizeof(state);
  uint8_t reply[18] = {0x01, wire[1]};
  uint8_t tag[16];
  if (!aes_gcm_encrypt_raw_key(key.data(), this->nonce_.data(), body, reply + 4, body_size, tag)) {
    this->reject(now);
    return false;
  }
  reply[2] = tag[0];
  reply[3] = tag[1];
  this->response_.assign(reinterpret_cast<const char *>(reply), 4 + body_size);
  this->last_request_ = frame;
  this->nonce_ = next;
  if (is_action) {
    this->command_ = command;
    this->last_action_lock_ = lock;
    this->stage_ = Stage::POLL;
    this->started_ = now;  // only a verified action extends the session
    this->polls_ = 0;
  } else {
    ++this->polls_;
  }
  return true;
}

void GcmSession::end(uint16_t connection) {
  if (this->connected_ && connection == this->connection_) this->reset();
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome

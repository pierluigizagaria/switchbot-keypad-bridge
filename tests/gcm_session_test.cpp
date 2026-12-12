#include <cassert>
#include <cstring>
#include <string>
#include "components/switchbot_keypad_bridge/gcm_session.h"
#include "components/switchbot_keypad_bridge/aes_ctr.h"

static uint8_t seed = 0;
extern "C" void esp_fill_random(void *data, size_t size) {
  std::memset(data, 0, size);
  static_cast<uint8_t *>(data)[11] = ++seed;
}
namespace esphome {
namespace switchbot_keypad_bridge {
// Deterministic crypto doubles isolate session policy. Test real AES separately.
bool aes_gcm_decrypt_verify_prefix(const uint8_t *, const uint8_t *nonce,
    const uint8_t *in, uint8_t *out, size_t n, const uint8_t (&tag)[2]) {
  if (tag[0] != nonce[11] || tag[1] != 0xA5) return false;
  std::memcpy(out, in, n);
  return true;
}
bool aes_gcm_encrypt_raw_key(const uint8_t *, const uint8_t *nonce,
    const uint8_t *in, uint8_t *out, size_t n, uint8_t *tag) {
  std::memcpy(out, in, n); tag[0] = nonce[11]; tag[1] = 0xA5; return true;
}
}
}
using namespace esphome::switchbot_keypad_bridge;
const std::array<uint8_t, 16> key{};
std::string handshake() { const char b[] = {0x57,0,0,0,0x0F,0x21,3,char(0x88)}; return {b,8}; }
std::string packet(uint8_t nonce, std::initializer_list<uint8_t> body) {
  std::string out;
  for (auto c : {uint8_t(0x57),uint8_t(0x88),nonce,uint8_t(0xA5)}) out += char(c);
  for (auto c : body) out += char(c);
  return out;
}
uint8_t open(GcmSession &s, uint32_t now = 0) {
  s.begin(1, now);
  assert(s.process(handshake(), 1, now, key, true));
  assert(s.response().size() == 20);
  auto value = s.response();
  assert(s.process(handshake(), 1, now, key, true));
  assert(s.response() == value);
  return uint8_t(value[15]);
}
// True when the frame just processed carried a new action to publish.
bool published(const GcmSession &s) { return s.command().type != CommandType::UNKNOWN; }
const std::initializer_list<uint8_t> POLL = {0x0F,0x4F,0x81,1};
std::string unlock(uint8_t nonce, uint8_t method, uint8_t index) {
  return packet(nonce, {0x0F,0x4E,1,3,method,0x80,index,0});
}
int main() {
  for (auto method : {uint8_t(0x0C),uint8_t(0x04),uint8_t(0x08)}) {
    GcmSession s; auto n = open(s);
    auto action = packet(n, {0x0F,0x4E,1,3,method,0x80,0x0B,0});
    assert(s.process(action,1,10,key,true));
    assert(s.response().size() == 9);
    assert(s.command().type==CommandType::UNLOCK);
    assert(s.command().method==static_cast<UnlockMethod>(method) && s.command().credential_index==1);
    auto response = s.response();
    assert(s.process(action,1,20,key,true) && s.response() == response && !published(s));
    for (uint8_t i=1; i<=3; ++i) {
      auto poll = packet(n+i,{0x0F,0x4F,0x81,1});
      assert(s.process(poll,1,100+i,key,true));
      assert(s.response().size()==18 && uint8_t(s.response()[4])==0x94 && !published(s));
    }
    auto poll_repeat = packet(n+3,{0x0F,0x4F,0x81,1});
    response = s.response();
    assert(s.process(poll_repeat,1,200,key,true) && s.response() == response);
    s.end(1);
    auto next = open(s,600);
    assert(next != n);
    assert(!s.process(action,1,601,key,true) && !published(s));
  }
  GcmSession lock; auto n=open(lock);
  assert(lock.process(packet(n,{0x0F,0x4E,1,3,0,0,0,0}),1,1,key,true));
  assert(uint8_t(lock.response()[4])==0x86 && lock.command().type==CommandType::LOCK);
  assert(lock.process(packet(n+1,{0x0F,0x4F,0x81,1}),1,2,key,true));
  assert(uint8_t(lock.response()[4])==0x86);

  GcmSession invalid; n=open(invalid);
  auto altered=packet(n,{0x0F,0x4E,1,3,0x0C,0x80,0x0B,0}); altered[3]^=1;
  assert(!invalid.process(altered,1,1,key,true) && !published(invalid));
  altered[3]^=1;
  assert(!invalid.process(altered,1,2,key,true) && !published(invalid));

  GcmSession stale; n=open(stale);
  auto request=packet(n,{0x0F,0x4E,1,3,0x0C,0x80,0x0B,0});
  assert(stale.process(request,1,1,key,true));
  assert(stale.process(packet(n+1,{0x0F,0x4F,0x81,1}),1,2,key,true));
  assert(!stale.process(request,1,3,key,true) && !published(stale));

  // A connection that never delivers an action expires from its start.
  GcmSession timeout; n=open(timeout);
  assert(!timeout.process(unlock(n,0x0C,0x0B),1,10000,key,true) && !published(timeout));

  GcmSession poll_first; n=open(poll_first);
  assert(!poll_first.process(packet(n,POLL),1,1,key,true));

  // Following credentials: each opening offers the next unused counter value,
  // and is repeatable without consuming it.
  GcmSession following; n=open(following);
  assert(following.process(unlock(n,0x0C,0x0B),1,1,key,true));
  assert(following.process(packet(n+1,POLL),1,2,key,true));
  for (uint8_t i=1; i<=5; ++i) {
    const uint8_t counter = n + 2*i;
    for (int repeat=0; repeat<2; ++repeat) {
      assert(following.process(handshake(),1,i*100,key,true) && !published(following));
      assert(following.response().size()==20 && uint8_t(following.response()[15])==counter);
    }
    assert(following.process(unlock(counter,0x04,0x0B+i),1,i*100+1,key,true));
    assert(following.command().method==UnlockMethod::PIN);
    assert(following.command().credential_wire_index==0x0B+i);
    assert(following.process(packet(counter+1,POLL),1,i*100+2,key,true) && !published(following));
  }

  // Back-to-back actions need neither a poll nor an opening in between, and
  // polls report the latest one.
  GcmSession burst; n=open(burst);
  assert(burst.process(unlock(n,0x0C,0x0B),1,1,key,true) && published(burst));
  assert(burst.process(packet(n+1,{0x0F,0x4E,1,3,0,0,0,0}),1,2,key,false));
  assert(burst.command().type==CommandType::LOCK && uint8_t(burst.response()[4])==0x96);
  assert(burst.process(packet(n+2,POLL),1,3,key,true) && uint8_t(burst.response()[4])==0x86);

  // Replaying an earlier action fails, including right after a new opening.
  for (bool reopen : {false, true}) {
    GcmSession replay; n=open(replay);
    const auto earlier = unlock(n,0x0C,0x0B);
    assert(replay.process(earlier,1,1,key,true));
    if (!reopen) assert(replay.process(unlock(n+1,0x0C,0x0C),1,2,key,true));
    else assert(replay.process(handshake(),1,2,key,true));
    assert(!replay.process(earlier,1,3,key,true) && !published(replay));
    // The first invalid frame ends the session, even for the valid counter.
    assert(!replay.process(unlock(reopen ? n+1 : n+2,0x0C,0x0D),1,4,key,true) && !published(replay));
  }

  // Each verified action restarts the deadline and the poll budget.
  GcmSession extended; n=open(extended);
  for (uint32_t i=0; i<4; ++i) {
    assert(extended.process(unlock(n++,0x0C,0x0B+i),1,9000*(i+1),key,true));
    for (uint8_t p=0; p<16; ++p)
      assert(extended.process(packet(n++,POLL),1,9000*(i+1)+p,key,true));
  }

  // Polls, duplicates and openings do not: an idle link expires 10 s after
  // its last verified action.
  GcmSession idle; n=open(idle);
  assert(idle.process(unlock(n,0x0C,0x0B),1,5000,key,true));
  assert(idle.process(unlock(n,0x0C,0x0B),1,13000,key,true));
  assert(idle.process(packet(n+1,POLL),1,14000,key,true));
  assert(idle.process(handshake(),1,14999,key,true));
  assert(!idle.process(handshake(),1,15000,key,true));
  assert(!idle.process(unlock(n+2,0x0C,0x0C),1,15001,key,true) && !published(idle));

  GcmSession wrong_connection; n=open(wrong_connection);
  assert(!wrong_connection.process(packet(n,{0x0F,0x4E,1,3,0x0C,0x80,0x0B,0}),2,1,key,true));
  wrong_connection.end(2);
  assert(wrong_connection.process(packet(n,{0x0F,0x4E,1,3,0x0C,0x80,0x0B,0}),1,3,key,true));
  GcmSession rate;
  for (uint32_t i = 0; i < 3; ++i) {
    auto counter = open(rate, i * 1000);
    auto bad = packet(counter,{0x0F,0x4E,1,3,0x0C,0x80,0x0B,0});
    bad[3] ^= 1;
    assert(!rate.process(bad,1,i * 1000 + 1,key,true));
    rate.end(1);
  }
  rate.begin(1,4000);
  assert(!rate.process(handshake(),1,4001,key,true));
  rate.end(1);
  open(rate,61000);

  GcmSession too_many;
  n = open(too_many);
  assert(too_many.process(packet(n,{0x0F,0x4E,1,3,0x0C,0x80,0x0B,0}),1,1,key,true));
  for (uint8_t i=1; i<=16; ++i)
    assert(too_many.process(packet(n+i,{0x0F,0x4F,0x81,1}),1,100+i,key,true));
  assert(!too_many.process(packet(n+17,{0x0F,0x4F,0x81,1}),1,200,key,true));

  // Both project family slots negotiate; pin the slot for this session.
  GcmSession vision;
  vision.begin(1,0);
  auto vision_open = handshake();
  vision_open[7] = char(0xC6);
  assert(vision.process(vision_open,1,0,key,true));
  n = uint8_t(vision.response()[15]);
  auto vision_request = packet(n,{0x0F,0x4E,1,3,0x04,0x80,0x0B,0});
  vision_request[1] = char(0xC6);
  assert(vision.process(vision_request,1,1,key,true));
  auto wrong_slot_poll = packet(n+1,{0x0F,0x4F,0x81,1});
  assert(!vision.process(wrong_slot_poll,1,2,key,true));

  // The slot stays pinned when the exchange is reopened.
  GcmSession pinned; open(pinned);
  assert(!pinned.process(vision_open,1,1,key,true));
}

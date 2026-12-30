// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

// Which TDX nodes may join: only those whose verified quote carries an
// (MRTD, RTMR0, RTMR1, RTMR2) tuple governance registered. Each case runs the
// same steps as the join check in src/node/quote.cpp: verdict -> key -> lookup.

#include "ccf/service/tables/tdx_runtime_measurements.h"

#include "kv/null_encryptor.h"
#include "kv/store.h"

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

using ccf::CodeStatus;
using ccf::TdxRuntimeMeasurements;
namespace Tables = ccf::Tables;

namespace
{
  const std::vector<uint8_t> mrtd(48, 0xaa);
  const std::vector<uint8_t> rtmr0(48, 0x00);
  const std::vector<uint8_t> rtmr0_other_size(48, 0x01);
  const std::vector<uint8_t> rtmr1(48, 0x11);
  const std::vector<uint8_t> rtmr2(48, 0x22);
  const std::vector<uint8_t> rtmr2_debug_console(48, 0x23);
  const std::vector<uint8_t> rtmr3(48, 0x33);

  // A store that commits, as the node's does, without real ledger encryption.
  struct TestStore : ccf::kv::Store
  {
    TestStore()
    {
      set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    }
  };

  ccf::pal::tdx::Verdict verdict(
    const std::vector<uint8_t>& rtmr2_value, bool all_four_rtmrs = true)
  {
    ccf::pal::tdx::Verdict v;
    v.launch_measurement.data = mrtd;
    v.runtime_measurements = {rtmr0, rtmr1, rtmr2_value};
    if (all_four_rtmrs)
    {
      v.runtime_measurements.push_back(rtmr3);
    }
    return v;
  }

  const auto registered_key =
    ccf::tdx_runtime_measurements_key(mrtd, rtmr0, rtmr1, rtmr2);

  void put(ccf::kv::Store& store, const std::string& key, bool then_remove)
  {
    auto tx = store.create_tx();
    auto table =
      tx.rw<TdxRuntimeMeasurements>(Tables::NODE_TDX_RUNTIME_MEASUREMENTS);
    table->put(key, CodeStatus::ALLOWED_TO_JOIN);
    if (then_remove)
    {
      table->remove(key);
    }
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  // The join decision, as quote.cpp makes it.
  bool may_join(ccf::kv::Store& store, const ccf::pal::tdx::Verdict& v)
  {
    const auto key = ccf::tdx_runtime_measurements_key(v);
    if (!key.has_value())
    {
      return false;
    }
    auto tx = store.create_read_only_tx();
    return ccf::is_tdx_runtime_measurement_allowed(tx, key.value());
  }
}

TEST_CASE("the key is lowercase hex, colon-separated, as governance writes it")
{
  CHECK(
    ccf::tdx_runtime_measurements_key(verdict(rtmr2)) ==
    std::string(96, 'a') + ":" + std::string(96, '0') + ":" +
      std::string(96, '1') + ":" + std::string(96, '2'));
}

TEST_CASE("a node with a registered tuple may join")
{
  TestStore store;
  put(store, registered_key, false);
  CHECK(may_join(store, verdict(rtmr2)));
}

TEST_CASE(
  "the same MRTD with an unregistered command line (RTMR2) may not join")
{
  TestStore store;
  put(store, registered_key, false);
  CHECK_FALSE(may_join(store, verdict(rtmr2_debug_console)));
}

TEST_CASE("the same guest image with an unregistered RTMR0 may not join")
{
  TestStore store;
  put(store, registered_key, false);
  auto other = verdict(rtmr2);
  other.runtime_measurements[0] = rtmr0_other_size;
  CHECK_FALSE(may_join(store, other));

  const auto only_rtmr0_differs = [&](const ccf::pal::tdx::Verdict& v) {
    auto tx = store.create_read_only_tx();
    return ccf::is_tdx_runtime_measurement_allowed_with_other_rtmr0(
      tx, ccf::tdx_runtime_measurements_key(v).value());
  };
  CHECK(only_rtmr0_differs(other));
  CHECK_FALSE(only_rtmr0_differs(verdict(rtmr2)));
  other.runtime_measurements[2] = rtmr2_debug_console;
  CHECK_FALSE(only_rtmr0_differs(other));
}

TEST_CASE("a tuple without RTMR0 admits no node")
{
  TestStore store;
  const auto hex = [](const std::vector<uint8_t>& v) {
    return ccf::ds::to_hex(v);
  };
  put(store, hex(mrtd) + ":" + hex(rtmr1) + ":" + hex(rtmr2), false);
  put(store, "not a tuple", false);
  CHECK_FALSE(may_join(store, verdict(rtmr2)));

  auto tx = store.create_read_only_tx();
  CHECK_FALSE(ccf::is_tdx_runtime_measurement_allowed_with_other_rtmr0(
    tx, registered_key));
}

TEST_CASE("an MRTD with no registered tuple may not join")
{
  TestStore store;
  CHECK_FALSE(may_join(store, verdict(rtmr2)));
}

TEST_CASE("a quote without all four RTMRs may not join")
{
  TestStore store;
  put(store, registered_key, false);
  const auto three = verdict(rtmr2, false);
  CHECK_FALSE(ccf::tdx_runtime_measurements_key(three).has_value());
  CHECK_FALSE(may_join(store, three));
}

TEST_CASE("a retired tuple may not join")
{
  TestStore store;
  put(store, registered_key, true);
  CHECK_FALSE(may_join(store, verdict(rtmr2)));
}

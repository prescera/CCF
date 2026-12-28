// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

// How a libtav verdict becomes a pal::tdx::Verdict, and in particular that a
// debug TD is refused whatever the hardware policy allowed. No hardware and no
// collateral: the verdict JSON is what libtav would have returned.

#include "ccf/pal/attestation_tdx.h"

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include <string>

namespace
{
  std::string hex(char c, size_t bytes)
  {
    return std::string(bytes * 2, c);
  }

  std::string verdict_json(
    const std::string& debug_field,
    size_t rtmrs = 4,
    const std::string& top_level_field = "")
  {
    std::string list;
    for (size_t i = 0; i < rtmrs; ++i)
    {
      list += (i ? "," : "") + std::string("\"") + hex('0' + i, 48) + "\"";
    }
    return std::string("{\"trusted\":true,\"tcb_status\":\"UpToDate\",") +
      "\"collateral\":{\"channel\":\"standard\",\"tcb_eval_data_number\":17}," +
      "\"claims\":{\"launch_measurement\":\"" + hex('a', 48) + "\"," +
      "\"config_id\":\"" + hex('b', 48) + "\"," + "\"report_data\":\"" +
      hex('c', 64) + "\"," + "\"runtime_measurements\":[" + list + "]" +
      debug_field + "}" + top_level_field + "}";
  }
}

TEST_CASE("a verdict for a TD that is not in debug mode is accepted")
{
  const auto v =
    ccf::pal::tdx::verdict_from_json(verdict_json(",\"debug\":false"));
  CHECK_FALSE(v.debug);
  REQUIRE(v.runtime_measurements.size() == 4);
  CHECK(v.runtime_measurements[2] == std::vector<uint8_t>(48, 0x22));
  CHECK(v.tcb_evaluation_data_number == 17);
}

TEST_CASE("a debug TD is refused, whatever the hardware policy allowed")
{
  CHECK_THROWS_WITH_AS(
    ccf::pal::tdx::verdict_from_json(verdict_json(",\"debug\":true")),
    doctest::Contains("debug mode"),
    std::logic_error);
}

TEST_CASE(
  "a verdict that does not say whether the TD is in debug mode is refused")
{
  CHECK_THROWS_WITH_AS(
    ccf::pal::tdx::verdict_from_json(verdict_json("")),
    doctest::Contains("does not say"),
    std::logic_error);
  CHECK_THROWS_AS(
    ccf::pal::tdx::verdict_from_json(verdict_json(",\"debug\":\"false\"")),
    std::logic_error);
}

TEST_CASE("a verdict that needed a grace window is refused")
{
  const auto with = [](const std::string& degradations) {
    return verdict_json(
      ",\"debug\":false", 4, ",\"degradations\":" + degradations);
  };

  CHECK_NOTHROW(ccf::pal::tdx::verdict_from_json(with("[]")));

  // "other" stands for a kind that libtav does not have today.
  for (const std::string kind :
       {"collateral_expiry", "tcb_recovery", "root_rotation", "other"})
  {
    CAPTURE(kind);
    CHECK_THROWS_WITH_AS(
      ccf::pal::tdx::verdict_from_json(with("[{\"kind\":\"" + kind + "\"}]")),
      doctest::Contains(kind.c_str()),
      std::logic_error);
  }
}

TEST_CASE("a verdict without all four RTMRs is refused")
{
  CHECK_THROWS_AS(
    ccf::pal::tdx::verdict_from_json(verdict_json(",\"debug\":false", 3)),
    std::logic_error);
}

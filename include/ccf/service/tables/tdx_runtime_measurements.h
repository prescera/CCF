// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/hex.h"
#include "ccf/pal/attestation_tdx.h"
#include "ccf/service/code_status.h"
#include "ccf/service/map.h"
#include "ccf/tx.h"

#include <fmt/format.h>
#include <optional>
#include <string>
#include <vector>

namespace ccf
{
  // The (MRTD, RTMR1, RTMR2) tuples a node is permitted to join with.
  //
  // MRTD measures only the virtual firmware. The guest kernel lands in RTMR1
  // and the kernel command line -- which carries the dm-verity root hash of
  // the guest image, and any debug switches such as a debug console -- in
  // RTMR2. Admitting a node on MRTD and MRCONFIGID alone would let a host boot
  // the approved initdata on a different kernel or command line and still be
  // trusted. So a TDX node must also present a tuple governance registered,
  // and a node whose MRTD has no registered tuple is refused: fail closed.
  //
  // Keyed by tdx_runtime_measurements_key(): lowercase hex, colon-separated,
  // which is also how the governance actions write it.
  using TdxRuntimeMeasurements = ServiceMap<std::string, CodeStatus>;

  namespace Tables
  {
    static constexpr auto NODE_TDX_RUNTIME_MEASUREMENTS =
      "public:ccf.gov.nodes.tdx.runtime_measurements";
  }

  inline std::string tdx_runtime_measurements_key(
    const std::vector<uint8_t>& mrtd,
    const std::vector<uint8_t>& rtmr1,
    const std::vector<uint8_t>& rtmr2)
  {
    return fmt::format(
      "{}:{}:{}",
      ccf::ds::to_hex(mrtd),
      ccf::ds::to_hex(rtmr1),
      ccf::ds::to_hex(rtmr2));
  }

  // The key for a verified quote, or nothing if it does not carry all four
  // RTMRs, in which case it cannot join.
  inline std::optional<std::string> tdx_runtime_measurements_key(
    const pal::tdx::Verdict& verdict)
  {
    if (verdict.runtime_measurements.size() != 4)
    {
      return std::nullopt;
    }
    return tdx_runtime_measurements_key(
      verdict.launch_measurement.data,
      verdict.runtime_measurements[1],
      verdict.runtime_measurements[2]);
  }

  // Whether this tuple was registered by governance and may join.
  inline bool is_tdx_runtime_measurement_allowed(
    ccf::kv::ReadOnlyTx& tx, const std::string& key)
  {
    const auto status =
      tx.ro<TdxRuntimeMeasurements>(Tables::NODE_TDX_RUNTIME_MEASUREMENTS)
        ->get(key);
    return status.has_value() && status.value() == CodeStatus::ALLOWED_TO_JOIN;
  }
}

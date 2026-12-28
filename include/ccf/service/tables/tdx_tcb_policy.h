// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/json.h"
#include "ccf/service/map.h"

#include <fmt/format.h>
#include <limits>
#include <string>
#include <vector>

namespace ccf
{
  // The consortium's floor on how current a joining TDX node's platform must
  // be.
  //
  // This exists because on Intel TDX the endorsing collateral is supplied to
  // each node rather than fetched from the vendor per quote, and a node may
  // present the collateral it was given. Intel-signed collateral cannot be
  // forged, but an operator could hold their node at an older, still-valid
  // epoch under which their platform still appraises as UpToDate. Without a
  // floor recorded here, each node's own configuration would decide how current
  // it has to be, which is the operator deciding their own admission criteria.
  //
  // A TDX node can only join if there is an entry for its platform or a default
  // entry, so governance must set one before the first join.
  //
  // The SEV-SNP counterpart is SnpTcbVersionMap. It is keyed by CPUID because
  // AMD's TCB is a per-product version tuple; Intel's is a per-FMSPC evaluation
  // number plus a status, so the shape differs.
  struct TdxTcbPolicy
  {
    // Minimum acceptable tcbEvaluationDataNumber. Intel increments this on
    // every TCB recovery, so it is monotonic and is the meaningful floor: it
    // says "collateral at least this recent", which a status string cannot.
    uint32_t minimum_tcb_evaluation_data_number = 0;

    // TCB statuses a joining node may present. Empty means UpToDate only.
    // Deliberately not defaulted to something permissive: accepting
    // OutOfDate should be a recorded decision, not a fallback.
    std::vector<std::string> accepted_tcb_statuses = {};

    // The collateral channel a joining node must declare, "standard" or
    // "early". This is informational. Intel's signed collateral does not say
    // which channel it was published on, so a node can declare either one. It
    // catches a node configured for the wrong channel. To require recent
    // collateral, set minimum_tcb_evaluation_data_number, which is signed.
    std::string tcb_channel = "standard";

    bool operator==(const TdxTcbPolicy&) const = default;
  };

  // Reading a number into 32 bits wraps around: 4294967317 would become 21.
  inline void check_minimum_tcb_evaluation_data_number(const nlohmann::json& j)
  {
    constexpr auto name = "minimum_tcb_evaluation_data_number";
    const auto it = j.find(name);
    if (
      it != j.end() &&
      (!it->is_number_integer() || it->get<int64_t>() < 0 ||
       it->get<int64_t>() > std::numeric_limits<uint32_t>::max()))
    {
      throw ccf::JsonParseError(fmt::format(
        "{} is {}, which is not an integer from 0 to {}",
        name,
        it->dump(),
        std::numeric_limits<uint32_t>::max()));
    }
  }

  DECLARE_JSON_TYPE_IMPL(
    TdxTcbPolicy,
    ,
    to_json_optional_fields(j, t),
    check_minimum_tcb_evaluation_data_number(j),
    from_json_optional_fields(j, t),
    ,
    fill_json_schema_optional_fields(j, t),
    ,
    add_schema_components_optional_fields(doc, j, t));
  DECLARE_JSON_REQUIRED_FIELDS(TdxTcbPolicy);
  DECLARE_JSON_OPTIONAL_FIELDS(
    TdxTcbPolicy,
    minimum_tcb_evaluation_data_number,
    accepted_tcb_statuses,
    tcb_channel);

  // Keyed by FMSPC (12 hex characters), which identifies a platform model and
  // configuration, because that is the granularity Intel publishes collateral
  // at. The empty key is the default applied to any FMSPC without its own
  // entry.
  using TdxTcbPolicyMap = ServiceMap<std::string, TdxTcbPolicy>;

  namespace Tables
  {
    static constexpr auto TDX_TCB_POLICIES =
      "public:ccf.gov.nodes.tdx.tcb_policies";
  }
}

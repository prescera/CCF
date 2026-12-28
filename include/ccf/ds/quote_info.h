// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#pragma once
#include "ccf/ds/json.h"

#include <vector>

namespace ccf
{
  enum class QuoteFormat : uint8_t
  {
    oe_sgx_v1 = 0,
    insecure_virtual = 1,
    amd_sev_snp_v1 = 2,
    intel_tdx_v1 = 3
  };

  DECLARE_JSON_ENUM(
    QuoteFormat,
    {{QuoteFormat::oe_sgx_v1, "OE_SGX_v1"},
     {QuoteFormat::insecure_virtual, "Insecure_Virtual"},
     {QuoteFormat::amd_sev_snp_v1, "AMD_SEV_SNP_v1"},
     {QuoteFormat::intel_tdx_v1, "Intel_TDX_v1"}});

  /// Describes a quote (attestation) from trusted hardware
  struct QuoteInfo
  {
    /// Quote format
    QuoteFormat format = QuoteFormat::oe_sgx_v1;
    /// Enclave quote
    std::vector<uint8_t> quote;
    /// Quote endorsements. On Intel TDX, a JSON document with the Intel
    /// collateral that the node took from its own bundle, and the channel that
    /// it came from.
    std::vector<uint8_t> endorsements;
    /// UVM endorsements (SNP-only)
    std::optional<std::vector<uint8_t>> uvm_endorsements;
    /// Endorsed TCB (hex-encoded) (SNP-only)
    std::optional<std::string> endorsed_tcb = std::nullopt;
  };

  DECLARE_JSON_TYPE_WITH_OPTIONAL_FIELDS(QuoteInfo);
  DECLARE_JSON_REQUIRED_FIELDS(QuoteInfo, format, quote, endorsements);
  DECLARE_JSON_OPTIONAL_FIELDS(QuoteInfo, uvm_endorsements, endorsed_tcb);
}

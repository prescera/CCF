// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/pal/attestation.h"

#include <optional>
#include <string>
#include <string_view>

namespace ccf::pal::tdx
{
  // Where this node's endorsing collateral comes from, and under what policy it
  // is appraised.
  //
  // Intel's collateral is published per platform *model* (identified by FMSPC),
  // not per node, and it expires roughly monthly, so it is supplied to the
  // platform out-of-band -- across a data diode in an air-gapped deployment --
  // as a signed bundle on disk. A node takes the collateral for its own
  // platform from its bundle and sends it with its quote, as the quote's
  // endorsements. Other nodes verify the quote against those, so they need no
  // collateral for a platform model other than their own. A quote without
  // endorsements is verified against the bundle of the node that verifies it,
  // and fails if that has nothing for the quote's platform model.
  struct CollateralConfig
  {
    // A bundle directory, or a root containing a `current` symlink to one. The
    // library verifies the bundle's Ed25519 signature before parsing anything
    // in it, so this path does not need to be on trusted storage.
    std::string bundle_dir;

    // 64 hex characters: the Ed25519 public key the bundle manifest is signed
    // with. This is the trust anchor for the collateral supply chain and
    // belongs in the node's configuration, not in the bundle.
    std::string syncer_pubkey_hex;

    // A libtav HardwarePolicy as JSON: accepted TCB statuses, the TCB channel
    // (`standard` or `early`), advisory denylist.
    // Absent means the library's default policy, which accepts UpToDate and
    // SWHardeningNeeded on the `standard` channel.
    //
    // It applies in addition to the TCB policy in the KV, so it can only refuse
    // more nodes than governance does. Two things that a libtav policy can
    // allow are refused here whatever it says: a TD in debug mode, and a quote
    // that passes only under a freshness grace window.
    //
    // Note that the channel is a deployment decision that can flip a verdict on
    // otherwise identical hardware: the same quote can be UpToDate against
    // `standard` and OutOfDate against `early`. It has no safe default and
    // should be set deliberately.
    std::optional<std::string> policy_json = std::nullopt;

    bool operator==(const CollateralConfig&) const = default;
  };

  // Install the collateral configuration for this process. Must be called
  // before any quote is generated or verified, and is a no-op on platforms
  // other than TDX. Mirrors how `ccf::pal::platform` is settled once during
  // startup: quote verification is reached through `verify_quote()`, whose
  // signature carries no configuration, so the configuration is process state
  // rather than a parameter.
  void set_collateral_config(const CollateralConfig& config);

  // Whether a collateral configuration has been installed. Verification of a
  // TDX quote without one is an error, not an unverified pass.
  bool has_collateral_config();

  // What libtav concluded about a quote, in CCF's vocabulary.
  //
  // A verdict is the audit trail behind a trust decision, so more than the two
  // values `verify_quote()` can return is carried here: the TCB appraisal and
  // the collateral that produced it are what a join policy needs to judge, and
  // what an auditor re-reading the ledger later needs to see.
  struct Verdict
  {
    // MRTD: the launch measurement, 48 bytes.
    PlatformAttestationMeasurement launch_measurement;
    // MRCONFIGID: the settable launch configuration claim, 48 bytes. On Kata
    // Confidential Containers this is SHA-384 of the TD's initdata document.
    // The SEV-SNP analogue is HOST_DATA, which is 32 bytes -- hence a separate
    // type and a separate KV table rather than a widened HostData.
    PlatformAttestationMeasurement config_id;
    // 64 bytes. CCF places SHA-256 of the node's public key in the first 32.
    std::vector<uint8_t> report_data;
    // RTMR0..RTMR3, 48 bytes each, in register order. On direct boot MRTD
    // measures only the virtual firmware. What the host gives the guest before
    // it boots, such as ACPI tables, lands in RTMR0, and the guest kernel and
    // command line (and through it a dm-verity root hash) in RTMR1 and RTMR2,
    // so these are what bind a quote to a guest image. Passed through, not
    // judged.
    std::vector<std::vector<uint8_t>> runtime_measurements;

    // Intel's appraisal of the platform's firmware and microcode state.
    std::string tcb_status;
    // Intel's TCB-recovery counter for the collateral used. Monotonic, and the
    // sane thing for a join policy to set a floor on: it says "collateral at
    // least this recent", which a status string cannot.
    uint32_t tcb_evaluation_data_number = 0;
    // "standard" or "early", as declared by whoever supplied the collateral.
    // Informational: the signed collateral does not name its channel, so this
    // cannot be checked. Use tcb_evaluation_data_number to decide whether the
    // collateral is recent enough.
    std::string tcb_channel;
    // The platform model and configuration this quote came from, 12 hex
    // characters. Intel publishes collateral per FMSPC, so this is also the
    // granularity at which a join policy is expressed.
    std::string fmspc;
    std::vector<std::string> advisory_ids;

    // The DEBUG bit of the TD's attributes. A returned verdict always has it
    // false: verdict_from_json() refuses a debug TD outright.
    bool debug = true;
  };

  // Turn libtav's verdict JSON into a Verdict. Throws if a claim is missing or
  // malformed, if the TD is in debug mode, or if the quote passed only under a
  // grace window, whatever the hardware policy allowed. verify() uses this; it
  // is separate so it can be tested without hardware or collateral.
  Verdict verdict_from_json(std::string_view tav_verdict);

  // Verify a TDX quote and return everything CCF needs from it.
  //
  // Throws if the quote is not authentic, or if its TCB does not satisfy the
  // locally configured hardware policy. A returned Verdict therefore always
  // describes genuine Intel hardware; whether the measurements it reports are
  // the *approved* ones is a separate, KV-governed question.
  Verdict verify(const QuoteInfo& quote_info);

  // Produce this node's quote over `report_data`, and hand it to the callback.
  //
  // The callback exists for symmetry with the SEV-SNP path, where it is the
  // hook that fetches endorsements from a server before the node may start. On
  // TDX there is nothing to fetch, so it is invoked immediately, with the
  // collateral for this platform from the node's own bundle as endorsements.
  void generate_tdx_quote(
    PlatformAttestationReportData& report_data,
    RetrieveEndorsementCallback endorsement_cb);
}

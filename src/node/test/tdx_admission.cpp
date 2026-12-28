// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

// Which TDX nodes may start and join. The code under test is the node's own:
// pal::tdx::verify(), which verifies a quote.
//
// The evidence is a genuine quote with its Intel collateral (see
// 3rdparty/test/dcap-qvl), verified by the real libtav. The collateral has
// expired, and production code always verifies as of the system clock. So this
// binary is linked with --wrap for the few libtav functions the node calls,
// and the wrappers below set the time. Nothing in the node can do that.

#include "ccf/crypto/base64.h"
#include "ccf/crypto/eddsa_key_pair.h"
#include "ccf/ds/hex.h"
#include "ccf/pal/attestation_tdx.h"
#include "ds/files.h"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <tav/tav.h>

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

using namespace ccf;

namespace
{
  // A time at which the sample's collateral was valid.
  constexpr uint64_t sample_time = 1751624163;
  uint64_t verification_time = sample_time;

  // Whether a quote without endorsements is verified against the bundle that
  // the node is configured with, or against the sample's collateral.
  bool use_real_bundle = false;

  const std::filesystem::path sample_dir = TDX_SAMPLE_DIR;

  std::string sample_endorsements()
  {
    return nlohmann::json{
      {"collateral",
       files::slurp_json(sample_dir / "tdx_quote_collateral.json")},
      {"channel", "standard"}}
      .dump();
  }

  QuoteInfo sample_quote()
  {
    const auto endorsements = sample_endorsements();
    QuoteInfo q = {};
    q.format = QuoteFormat::intel_tdx_v1;
    q.quote = files::slurp(sample_dir / "tdx_quote");
    q.endorsements.assign(endorsements.begin(), endorsements.end());
    return q;
  }
}

// NOLINTBEGIN(bugprone-reserved-identifier)
extern "C"
{
  int32_t __real_tav_verify_quote_with_collateral(
    const uint8_t* quote,
    size_t quote_len,
    const char* collateral_json,
    const char* channel,
    const char* policy_json,
    const char* binding_json,
    uint64_t now_unix_secs,
    char** out_json);
  int32_t __real_tav_verify_quote(
    const uint8_t* quote,
    size_t quote_len,
    const char* bundle_dir,
    const char* syncer_pubkey_hex,
    const char* policy_json,
    const char* binding_json,
    uint64_t now_unix_secs,
    char** out_json);
  void __real_tav_string_free(char* s);

  static int32_t return_verdict(int32_t rc, char* out, char** out_json)
  {
    const std::string verdict = out == nullptr ? "" : out;
    __real_tav_string_free(out);
    *out_json = strdup(verdict.c_str());
    return rc;
  }

  int32_t __wrap_tav_verify_quote_with_collateral(
    const uint8_t* quote,
    size_t quote_len,
    const char* collateral_json,
    const char* channel,
    const char* policy_json,
    const char* binding_json,
    uint64_t now_unix_secs,
    char** out_json)
  {
    // Zero is the system clock, the only time the node may ask for.
    CHECK(now_unix_secs == 0);

    char* out = nullptr;
    const auto rc = __real_tav_verify_quote_with_collateral(
      quote,
      quote_len,
      collateral_json,
      channel,
      policy_json,
      binding_json,
      verification_time,
      &out);
    return return_verdict(rc, out, out_json);
  }

  // Verification against the bundle on this node's disk, for a quote that came
  // without endorsements. The sample's collateral stands in for the bundle.
  int32_t __wrap_tav_verify_quote(
    const uint8_t* quote,
    size_t quote_len,
    const char* bundle_dir,
    const char* syncer_pubkey_hex,
    const char* policy_json,
    const char* binding_json,
    uint64_t now_unix_secs,
    char** out_json)
  {
    if (use_real_bundle)
    {
      CHECK(now_unix_secs == 0);
      char* out = nullptr;
      const auto rc = __real_tav_verify_quote(
        quote,
        quote_len,
        bundle_dir,
        syncer_pubkey_hex,
        policy_json,
        binding_json,
        verification_time,
        &out);
      return return_verdict(rc, out, out_json);
    }

    const auto collateral =
      files::slurp_string(sample_dir / "tdx_quote_collateral.json");
    return __wrap_tav_verify_quote_with_collateral(
      quote,
      quote_len,
      collateral.c_str(),
      "standard",
      policy_json,
      binding_json,
      now_unix_secs,
      out_json);
  }

  // The wrappers above allocate with malloc.
  void __wrap_tav_string_free(char* s)
  {
    std::free(s);
  }
}

// NOLINTEND(bugprone-reserved-identifier)

namespace
{
  // Undoes what a test case changed.
  struct Fixture
  {
    Fixture()
    {
      pal::tdx::set_collateral_config(
        {.bundle_dir = "unused",
         .syncer_pubkey_hex = std::string(64, '0'),
         .policy_json = std::nullopt});
    }

    ~Fixture()
    {
      verification_time = sample_time;
      use_real_bundle = false;
    }
  };

  constexpr uint64_t one_day = 24 * 60 * 60;

  // A signed bundle on disk, with the sample's collateral.
  struct Bundle : Fixture
  {
    // The earliest nextUpdate in the sample's collateral.
    static constexpr uint64_t expires_at = 1752920163;

    std::filesystem::path dir;
    std::string syncer_pubkey_hex;

    Bundle()
    {
      const std::string file = "intel/tcb-standard/b0c06f000000.json";
      const auto collateral =
        files::slurp(sample_dir / "tdx_quote_collateral.json");
      const auto manifest = nlohmann::json{
        {"manifest_version", 1},
        {"epoch", 1},
        {"generated_at", sample_time},
        {"sync_cadence_secs", one_day},
        {"standard",
         {{"platforms",
           {{"b0c06f000000",
             {{"path", file},
              {"sha256", crypto::Sha256Hash(collateral).hex_str()},
              {"size", collateral.size()},
              {"expires_at", expires_at},
              {"valid_from", sample_time},
              {"tcb_eval_data_number",
               17}}}}}}}}.dump();

      const auto key = crypto::make_eddsa_key_pair(crypto::CurveID::CURVE25519);
      syncer_pubkey_hex = ccf::ds::to_hex(
        crypto::raw_from_b64url(key->private_key_jwk_eddsa().x));

      dir = std::filesystem::temp_directory_path() /
        fmt::format("tdx_admission_test_bundle.{}", ::getpid());
      std::filesystem::create_directories((dir / file).parent_path());
      files::dump(collateral, dir / file);
      files::dump(manifest, dir / "manifest.json");
      files::dump(
        key->sign(
          {reinterpret_cast<const uint8_t*>(manifest.data()), manifest.size()}),
        dir / "manifest.sig");

      use_real_bundle = true;
      set_policy(std::nullopt);
    }

    ~Bundle()
    {
      std::filesystem::remove_all(dir);
    }

    void set_policy(const std::optional<std::string>& policy)
    {
      pal::tdx::set_collateral_config(
        {.bundle_dir = dir,
         .syncer_pubkey_hex = syncer_pubkey_hex,
         .policy_json = policy});
    }
  };
}

TEST_CASE_FIXTURE(
  Bundle, "A quote is verified against its own endorsements, not the bundle")
{
  auto quote = sample_quote();
  auto without = quote;
  without.endorsements.clear();
  CHECK_NOTHROW(pal::tdx::verify(quote));
  CHECK_NOTHROW(pal::tdx::verify(without));

  // The bundle is good, but the endorsements are not.
  auto endorsements = nlohmann::json::parse(quote.endorsements);
  auto& signature = endorsements["collateral"]["tcb_info_signature"];
  auto damaged = signature.get<std::string>();
  damaged[0] = damaged[0] == '0' ? '1' : '0';
  signature = damaged;
  const auto text = endorsements.dump();
  auto bad = quote;
  bad.endorsements.assign(text.begin(), text.end());
  CHECK_THROWS(pal::tdx::verify(bad));

  // The endorsements are good, but the bundle is not.
  syncer_pubkey_hex = std::string(64, '0');
  set_policy(std::nullopt);
  CHECK_NOTHROW(pal::tdx::verify(quote));
  CHECK_THROWS(pal::tdx::verify(without));
}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

// Which TDX nodes may start and join. The code under test is the node's own:
// AttestationProvider::verify_quote_against_store(), which decides on a join,
// NodeState::create(), which a node runs at Start, Join and Recover, and the
// endpoints that create a service and let a node join it.
//
// The evidence is a genuine quote with its Intel collateral (see
// 3rdparty/test/dcap-qvl), verified by the real libtav. The collateral has
// expired, and production code always verifies as of the system clock. So this
// binary is linked with --wrap for the few libtav functions the node calls,
// and the wrappers below set the time. Nothing in the node can do that.

#include "ccf/crypto/base64.h"
#include "ccf/crypto/eddsa_key_pair.h"
#include "ccf/crypto/hash_provider.h"
#include "ccf/ds/hex.h"
#include "ccf/js/core/context.h"
#include "ccf/js/extensions/tdx_attestation.h"
#include "ccf/node/quote.h"
#include "ccf/pal/attestation_tdx.h"
#include "ccf/service/tables/node_join_policy.h"
#include "ccf/service/tables/tdx_config_id.h"
#include "ccf/service/tables/tdx_measurements.h"
#include "ccf/service/tables/tdx_runtime_measurements.h"
#include "ccf/service/tables/tdx_tcb_policy.h"
#include "crypto/certs.h"
#include "ds/files.h"
#include "kv/null_encryptor.h"
#include "kv/store.h"
#include "node/node_state.h"
#include "node/rpc/member_frontend.h"
#include "node/rpc/node_frontend.h"
#include "node/rpc/node_frontend_utils.h"
#include "node/rpc/test/node_stub.h"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <optional>
#include <regex>
#include <set>
#include <tav/tav.h>

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

using namespace ccf;
using Result = QuoteVerificationResult;

namespace
{
  // A time at which the sample's collateral was valid.
  constexpr uint64_t sample_time = 1751624163;
  uint64_t verification_time = sample_time;

  // Changes single facts of the verdict on the genuine quote, for what no
  // public quote shows: a known node key, an initdata document, debug mode.
  std::function<void(nlohmann::json&)> edit_verdict = nullptr;

  // Whether a quote without endorsements is verified against the bundle that
  // the node is configured with, or against the sample's collateral.
  bool use_real_bundle = false;

  // What a libtav function returns instead of its own code, with its output
  // unchanged. An error must be refused even if the output looks good.
  std::optional<int32_t> verify_code;
  std::optional<int32_t> generate_code;
  std::optional<int32_t> export_code;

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
    std::string verdict = out == nullptr ? "" : out;
    __real_tav_string_free(out);

    if (rc == TAV_OK && edit_verdict != nullptr)
    {
      auto parsed = nlohmann::json::parse(verdict);
      edit_verdict(parsed);
      verdict = parsed.dump();
    }
    *out_json = strdup(verdict.c_str());
    return verify_code.value_or(rc);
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

  // The node's own quote. Its report data is not that of the node's key, which
  // only the primary checks.
  int32_t __wrap_tav_generate_quote(
    const uint8_t* /*report_data*/,
    size_t /*report_data_len*/,
    uint8_t** out_quote,
    size_t* out_quote_len,
    char** out_meta_json)
  {
    const auto quote = sample_quote().quote;
    *out_quote = static_cast<uint8_t*>(std::malloc(quote.size()));
    std::memcpy(*out_quote, quote.data(), quote.size());
    *out_quote_len = quote.size();
    *out_meta_json = strdup("{}");
    return generate_code.value_or(TAV_OK);
  }

  int32_t __wrap_tav_bundle_export_collateral(
    const uint8_t* /*quote*/,
    size_t /*quote_len*/,
    const char* /*bundle_dir*/,
    const char* /*syncer_pubkey_hex*/,
    const char* /*policy_json*/,
    char** out_json)
  {
    *out_json = strdup(sample_endorsements().c_str());
    return export_code.value_or(TAV_OK);
  }

  // The wrappers above allocate with malloc.
  void __wrap_tav_string_free(char* s)
  {
    std::free(s);
  }

  void __wrap_tav_bytes_free(uint8_t* p, size_t /*len*/)
  {
    std::free(p);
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
      edit_verdict = nullptr;
      verification_time = sample_time;
      use_real_bundle = false;
      verify_code.reset();
      generate_code.reset();
      export_code.reset();
    }
  };

  // Every error code of libtav, and codes that it does not define today.
  const std::vector<int32_t> error_codes = {
    TAV_ERR_NULL_ARGUMENT,
    TAV_ERR_INVALID_UTF8,
    TAV_ERR_INVALID_JSON,
    TAV_ERR_BUNDLE,
    TAV_ERR_VERIFY,
    TAV_ERR_ATTEST,
    TAV_ERR_PANIC,
    -8,
    1,
    std::numeric_limits<int32_t>::min(),
    std::numeric_limits<int32_t>::max()};

  // Endorsements that overflow the stack of a parser without a depth limit.
  std::string nested_endorsements(size_t depth)
  {
    return R"({"channel":"standard","collateral":)" + std::string(depth, '[') +
      std::string(depth, ']') + "}";
  }

  std::vector<uint8_t> flipped(std::vector<uint8_t> v)
  {
    v[0] ^= 1;
    return v;
  }

  const std::vector<uint8_t> node_key(120, 1);

  void bind_to_node_key(nlohmann::json& verdict)
  {
    auto report_data = ccf::crypto::Sha256Hash(node_key).hex_str();
    report_data.resize(128, '0');
    verdict["claims"]["report_data"] = report_data;
  }

  // What governance registered. By default, all that the sample needs.
  struct Registered
  {
    std::vector<uint8_t> config_id;
    std::vector<uint8_t> mrtd;
    std::vector<std::string> tuples;
    std::map<std::string, TdxTcbPolicy> tcb_policies;
    std::optional<std::string> node_join_policy;

    Registered(const pal::tdx::Verdict& v) :
      config_id(v.config_id.data),
      mrtd(v.launch_measurement.data),
      tuples({tdx_runtime_measurements_key(
        v.launch_measurement.data,
        v.runtime_measurements[0],
        v.runtime_measurements[1],
        v.runtime_measurements[2])}),
      tcb_policies({{"", {v.tcb_evaluation_data_number, {}, "standard"}}})
    {}
  };

  Result admit(
    const QuoteInfo& quote,
    const Registered& registered,
    const std::vector<uint8_t>& key = node_key,
    const std::optional<std::vector<uint8_t>>& statement = std::nullopt,
    const std::shared_ptr<NetworkIdentitySubsystemInterface>& service = nullptr,
    const std::optional<std::string>& raw_tcb_policy = std::nullopt)
  {
    kv::Store store;
    store.set_encryptor(std::make_shared<kv::NullTxEncryptor>());
    auto tx = store.create_tx();
    tx.rw<TdxConfigIdMap>(Tables::NODE_TDX_CONFIG_ID)
      ->put(pal::TdxConfigId(registered.config_id), "");
    tx.rw<TdxMeasurements>(Tables::NODE_TDX_MEASUREMENTS)
      ->put(
        pal::TdxAttestationMeasurement(registered.mrtd),
        CodeStatus::ALLOWED_TO_JOIN);
    for (const auto& tuple : registered.tuples)
    {
      tx.rw<TdxRuntimeMeasurements>(Tables::NODE_TDX_RUNTIME_MEASUREMENTS)
        ->put(tuple, CodeStatus::ALLOWED_TO_JOIN);
    }
    for (const auto& [fmspc, policy] : registered.tcb_policies)
    {
      tx.rw<TdxTcbPolicyMap>(Tables::TDX_TCB_POLICIES)->put(fmspc, policy);
    }
    if (raw_tcb_policy.has_value())
    {
      const kv::untyped::SerialisedEntry default_fmspc;
      tx.rw<kv::untyped::Map>(Tables::TDX_TCB_POLICIES)
        ->put(default_fmspc, {raw_tcb_policy->begin(), raw_tcb_policy->end()});
    }
    if (registered.node_join_policy.has_value())
    {
      tx.rw<CodeUpdatePolicy>(Tables::NODE_JOIN_POLICY)
        ->put(registered.node_join_policy.value());
    }
    REQUIRE(tx.commit() == kv::CommitResult::SUCCESS);

    auto read_tx = store.create_read_only_tx();
    pal::PlatformAttestationMeasurement measurement;
    return AttestationProvider::verify_quote_against_store(
      read_tx, quote, key, measurement, statement, service);
  }
}

TEST_CASE_FIXTURE(Fixture, "A genuine quote passes every check but the key")
{
  const auto quote = sample_quote();
  const auto verdict = pal::tdx::verify(quote);
  CHECK(verdict.tcb_status == "UpToDate");
  CHECK(verdict.tcb_evaluation_data_number == 17);
  CHECK(verdict.fmspc == "b0c06f000000");

  // Nobody here has the key the sample was made for, so the last check fails.
  CHECK(admit(quote, verdict) == Result::FailedInvalidQuotedPublicKey);
}

TEST_CASE_FIXTURE(Fixture, "A node that meets every condition is admitted")
{
  const auto quote = sample_quote();
  edit_verdict = bind_to_node_key;
  const auto verdict = pal::tdx::verify(quote);

  CHECK(admit(quote, verdict) == Result::Verified);
  CHECK(
    admit(quote, verdict, flipped(node_key)) ==
    Result::FailedInvalidQuotedPublicKey);
}

TEST_CASE_FIXTURE(Fixture, "Each registered value is required")
{
  const auto quote = sample_quote();
  const auto verdict = pal::tdx::verify(quote);
  Registered registered(verdict);

  SUBCASE("MRCONFIGID")
  {
    registered.config_id = flipped(registered.config_id);
    CHECK(admit(quote, registered) == Result::FailedInvalidHostData);
  }

  SUBCASE("MRTD")
  {
    registered.mrtd = flipped(registered.mrtd);
    CHECK(admit(quote, registered) == Result::FailedMeasurementNotFound);
  }

  SUBCASE("No tuple")
  {
    registered.tuples.clear();
    CHECK(admit(quote, registered) == Result::FailedMeasurementNotFound);
  }

  SUBCASE("Tuples with another RTMR0, RTMR1 or RTMR2")
  {
    const auto& rtmrs = verdict.runtime_measurements;
    registered.tuples = {
      tdx_runtime_measurements_key(
        registered.mrtd, flipped(rtmrs[0]), rtmrs[1], rtmrs[2]),
      tdx_runtime_measurements_key(
        registered.mrtd, rtmrs[0], flipped(rtmrs[1]), rtmrs[2]),
      tdx_runtime_measurements_key(
        registered.mrtd, rtmrs[0], rtmrs[1], flipped(rtmrs[2]))};
    CHECK(admit(quote, registered) == Result::FailedMeasurementNotFound);
  }

  SUBCASE("A tuple without RTMR0")
  {
    const auto& rtmrs = verdict.runtime_measurements;
    registered.tuples = {fmt::format(
      "{}:{}:{}",
      ccf::ds::to_hex(registered.mrtd),
      ccf::ds::to_hex(rtmrs[1]),
      ccf::ds::to_hex(rtmrs[2]))};
    CHECK(admit(quote, registered) == Result::FailedMeasurementNotFound);
  }
}

// What the node logs during a test case.
struct Log
{
  std::string text;

  struct Logger : logger::AbstractLogger
  {
    std::string& text;

    Logger(std::string& text_) : text(text_) {}

    void write(const logger::LogLine& line) override
    {
      text += line.msg + "\n";
    }
  };

  Log()
  {
    logger::config::loggers().emplace_back(std::make_unique<Logger>(text));
  }

  ~Log()
  {
    logger::config::loggers().pop_back();
  }
};

// The host chooses the guest's size and ACPI tables. Each choice gives another
// RTMR0 and changes no other value of the quote.
TEST_CASE_FIXTURE(
  Fixture, "A node with another RTMR0 is refused, and the log says why")
{
  Log logged;
  auto& log = logged.text;

  const auto quote = sample_quote();
  edit_verdict = bind_to_node_key;
  const Registered registered(pal::tdx::verify(quote));
  REQUIRE(admit(quote, registered) == Result::Verified);

  const std::string reason = "Only RTMR0 differs from a registered tuple";
  SUBCASE("Another memory size, number of vCPUs or ACPI table")
  {
    for (const std::string guest : {"8 GiB", "4 vCPUs", "an extra ACPI table"})
    {
      const auto rtmr0 = ccf::ds::to_hex(crypto::make_hash_provider()->hash(
        reinterpret_cast<const uint8_t*>(guest.data()),
        guest.size(),
        crypto::MDType::SHA384));
      edit_verdict = [&](nlohmann::json& v) {
        bind_to_node_key(v);
        v["claims"]["runtime_measurements"][0] = rtmr0;
      };
      log.clear();
      CHECK(admit(quote, registered) == Result::FailedMeasurementNotFound);
      CHECK(log.find(rtmr0) != std::string::npos);
      CHECK(log.find(reason) != std::string::npos);
    }
  }

  SUBCASE("Another kernel or command line has another reason")
  {
    for (const size_t i : {1, 2})
    {
      edit_verdict = [&](nlohmann::json& v) {
        bind_to_node_key(v);
        v["claims"]["runtime_measurements"][i] = std::string(96, '1');
      };
      log.clear();
      CHECK(admit(quote, registered) == Result::FailedMeasurementNotFound);
      CHECK(log.find("is not registered to join") != std::string::npos);
      CHECK(log.find(reason) == std::string::npos);
    }
  }
}

// Governance refuses such policies, but another constitution may store one.
TEST_CASE_FIXTURE(Fixture, "A TCB policy that cannot be read admits no node")
{
  const Log log;
  const auto quote = sample_quote();
  edit_verdict = bind_to_node_key;
  const Registered registered(pal::tdx::verify(quote));

  for (const std::string bad :
       {R"({"minimum_tcb_evaluation_data_number": 4294967296})",
        R"({"minimum_tcb_evaluation_data_number": 18446744073709551615})",
        R"({"minimum_tcb_evaluation_data_number": -1})",
        R"({"minimum_tcb_evaluation_data_number": 1.5})",
        R"({"minimum_tcb_evaluation_data_number": null})",
        R"({"accepted_tcb_statuses": null})",
        R"({"tcb_channel": null})"})
  {
    CAPTURE(bad);
    CHECK_THROWS(nlohmann::json::parse(bad).get<TdxTcbPolicy>());
    CHECK(
      admit(quote, registered, node_key, std::nullopt, nullptr, bad) ==
      Result::Failed);
    CHECK(log.text.find("cannot be read") != std::string::npos);
  }
  CHECK(
    log.text.find("is -1, which is not an integer from 0 to 4294967295") !=
    std::string::npos);
  CHECK(
    nlohmann::json::parse(
      R"({"minimum_tcb_evaluation_data_number":4294967295})")
      .get<TdxTcbPolicy>()
      .minimum_tcb_evaluation_data_number == 4294967295);
}

TEST_CASE_FIXTURE(Fixture, "The TCB policy is enforced")
{
  const auto quote = sample_quote();
  const auto verdict = pal::tdx::verify(quote);
  const auto number = verdict.tcb_evaluation_data_number;
  Registered registered(verdict);
  auto& policies = registered.tcb_policies;

  // The error of the check after this one.
  const auto passed = Result::FailedInvalidQuotedPublicKey;

  SUBCASE("Default minimum above the node's number")
  {
    policies[""].minimum_tcb_evaluation_data_number = number + 1;
    CHECK(admit(quote, registered) == Result::FailedInvalidTcbVersion);
  }

  SUBCASE("The platform's own entry replaces the default")
  {
    policies[verdict.fmspc] = {number + 1, {}, "standard"};
    CHECK(admit(quote, registered) == Result::FailedInvalidTcbVersion);

    policies[""].minimum_tcb_evaluation_data_number = number + 1;
    policies[verdict.fmspc] = {number, {}, "standard"};
    CHECK(admit(quote, registered) == passed);
  }

  SUBCASE("Status")
  {
    policies[""].accepted_tcb_statuses = {"SWHardeningNeeded"};
    CHECK(admit(quote, registered) == Result::FailedInvalidTcbVersion);
    policies[""].accepted_tcb_statuses = {"SWHardeningNeeded", "UpToDate"};
    CHECK(admit(quote, registered) == passed);

    // An empty list accepts UpToDate only.
    policies[""].accepted_tcb_statuses = {};
    edit_verdict = [](nlohmann::json& v) {
      v["tcb_status"] = "SWHardeningNeeded";
    };
    CHECK(admit(quote, registered) == Result::FailedInvalidTcbVersion);

    // A status other than UpToDate is not a grace window: it is governance's
    // to accept.
    policies[""].accepted_tcb_statuses = {"SWHardeningNeeded"};
    CHECK(admit(quote, registered) == passed);
  }

  SUBCASE("Declared channel")
  {
    policies[""].tcb_channel = "early";
    CHECK(admit(quote, registered) == Result::FailedInvalidTcbVersion);
  }

  SUBCASE("No policy")
  {
    policies.clear();
    CHECK(admit(quote, registered) == Result::FailedNoTcbPolicy);

    policies["00a06d080000"] = {number, {}, "standard"};
    CHECK(admit(quote, registered) == Result::FailedNoTcbPolicy);

    const auto [status, message] =
      quote_verification_error(Result::FailedNoTcbPolicy);
    CHECK(status == HTTP_STATUS_UNAUTHORIZED);
    CHECK(message.starts_with("No TCB policy is registered"));
  }
}

TEST_CASE_FIXTURE(Fixture, "Evidence that does not verify is refused")
{
  auto quote = sample_quote();
  const Registered registered(pal::tdx::verify(quote));

  SUBCASE("Changed quote")
  {
    // The first byte of report_data in a version 4 quote.
    quote.quote[48 + 520] ^= 1;
    CHECK(admit(quote, registered) == Result::Failed);
  }

  SUBCASE("Truncated quote")
  {
    quote.quote.resize(100);
    CHECK(admit(quote, registered) == Result::Failed);
  }

  SUBCASE("Expired collateral")
  {
    constexpr uint64_t one_year = 365 * 24 * 60 * 60;
    verification_time = sample_time + one_year;
    CHECK(admit(quote, registered) == Result::Failed);
  }

  SUBCASE("Debug TD")
  {
    edit_verdict = [](nlohmann::json& v) { v["claims"]["debug"] = true; };
    CHECK(admit(quote, registered) == Result::Failed);
  }
}

// The node's own policy file can refuse more than governance does, but cannot
// admit a node by itself.
namespace
{
  constexpr uint64_t one_day = 24 * 60 * 60;

  std::string policy_with_window(
    const std::string& window, const std::vector<std::string>& statuses)
  {
    return nlohmann::json{
      {"accepted_tcb_statuses", statuses},
      {"freshness",
       {{window,
         {{"mode", "grace"},
          {"until", sample_time + 10 * 365 * one_day},
          {"max_age", 10 * 365 * one_day}}}}}}
      .dump();
  }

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
  Bundle, "An expired bundle admits no node, whatever the policy file says")
{
  edit_verdict = bind_to_node_key;
  auto quote = sample_quote();
  quote.endorsements.clear();
  const Registered registered(pal::tdx::verify(quote));
  const auto window = policy_with_window("collateral_expiry", {"UpToDate"});

  for (const auto& policy : {std::optional<std::string>(), {window}})
  {
    CAPTURE(policy.has_value());
    set_policy(policy);
    verification_time = sample_time;
    CHECK(admit(quote, registered) == Result::Verified);
    verification_time = expires_at + one_day;
    CHECK(admit(quote, registered) == Result::Failed);
  }

  // It is CCF that refuses the last one: libtav accepts it.
  CHECK_THROWS_WITH(
    pal::tdx::verify(quote), doctest::Contains("collateral_expiry"));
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

TEST_CASE_FIXTURE(
  Fixture, "The policy file and governance write TCB statuses the same way")
{
  // Intel's spelling. libtav refuses a policy with a status that it does not
  // know.
  const std::vector<std::string> statuses = {
    "UpToDate",
    "SWHardeningNeeded",
    "ConfigurationNeeded",
    "ConfigurationAndSWHardeningNeeded",
    "OutOfDate",
    "OutOfDateConfigurationNeeded",
    "Revoked"};
  pal::tdx::set_collateral_config(
    {.bundle_dir = "unused",
     .syncer_pubkey_hex = std::string(64, '0'),
     .policy_json =
       nlohmann::json{{"accepted_tcb_statuses", statuses}}.dump()});
  CHECK(pal::tdx::verify(sample_quote()).tcb_status == "UpToDate");
}

TEST_CASE_FIXTURE(Fixture, "A TCB status under a grace window is refused")
{
  edit_verdict = bind_to_node_key;
  const auto quote = sample_quote();
  const Registered registered(pal::tdx::verify(quote));
  const auto set_policy = [](const std::string& policy) {
    pal::tdx::set_collateral_config(
      {.bundle_dir = "unused",
       .syncer_pubkey_hex = std::string(64, '0'),
       .policy_json = policy});
  };

  // The window is there, but this quote does not need it.
  set_policy(policy_with_window("tcb_recovery", {"UpToDate"}));
  CHECK(admit(quote, registered) == Result::Verified);

  // The quote's status is not in the file's list, so only the window lets it
  // pass.
  set_policy(policy_with_window("tcb_recovery", {"OutOfDate"}));
  CHECK(admit(quote, registered) == Result::Failed);
  CHECK_THROWS_WITH(pal::tdx::verify(quote), doctest::Contains("tcb_recovery"));

  // Without the window, libtav refuses it.
  set_policy(R"({"accepted_tcb_statuses": ["OutOfDate"]})");
  CHECK(admit(quote, registered) == Result::Failed);
}

TEST_CASE_FIXTURE(Fixture, "Every error code of libtav is a refusal")
{
  edit_verdict = bind_to_node_key;
  auto quote = sample_quote();
  const Registered registered(pal::tdx::verify(quote));

  SUBCASE("With the endorsements of the quote") {}

  SUBCASE("With the bundle of this node")
  {
    quote.endorsements.clear();
  }

  CHECK(admit(quote, registered) == Result::Verified);
  for (const auto code : error_codes)
  {
    CAPTURE(code);
    verify_code = code;
    CHECK(admit(quote, registered) == Result::Failed);
  }
}

// What a node checks about itself before it creates, joins or recovers a
// service.
namespace
{
  struct StubTransport : AbstractNodeTransport
  {
    void associate_node_address(
      const NodeId&, const std::string&, const std::string&) override
    {}

    void send(const NodeId&, NodeMsgType, const NodeId&, std::vector<uint8_t>&&)
      override
    {}

    void close(const NodeId&) override {}

    void set_inbound_handler(std::shared_ptr<NodeInboundHandler>) override {}
  };

  struct StubSessions : AbstractRPCSessions
  {
    bool reply_async(int64_t, bool, std::vector<uint8_t>&&) override
    {
      return true;
    }

    SessionMetrics get_session_metrics() override
    {
      return {};
    }

    void set_node_cert(const crypto::Pem&, const crypto::Pem&) override {}

    void set_network_cert(const crypto::Pem&, const crypto::Pem&) override {}

    void update_listening_interface_options(const NodeInfoNetwork&) override {}

    void set_custom_protocol_subsystem(
      std::shared_ptr<CustomProtocolSubsystem>) override
    {}

    void set_commit_callbacks_subsystem(
      std::shared_ptr<CommitCallbackSubsystem>) override
    {}
  };

  struct StubRuntime : AbstractRuntimeControl
  {
    void report_stopped() override {}

    void report_fatal_error(const std::string&) override {}

    void request_restart() override {}
  };

  struct StubLedger : AbstractLedgerSubsystemInterface
  {
    bool init(::consensus::Index, ::consensus::Index) override
    {
      return true;
    }

    bool append(std::vector<uint8_t>&&, bool) override
    {
      return true;
    }

    bool truncate(::consensus::Index, bool) override
    {
      return true;
    }

    bool commit(::consensus::Index) override
    {
      return true;
    }

    bool open() override
    {
      return true;
    }

    bool get_range(
      ::consensus::Index,
      ::consensus::Index,
      ::consensus::LedgerRangeCallback&&) override
    {
      ++reads;
      return true;
    }

    std::optional<std::filesystem::path> committed_ledger_path_with_idx(
      size_t) override
    {
      return std::nullopt;
    }

    std::optional<ccf::ledger::CommittedLedgerPrefixRange>
    committed_ledger_prefix_range_with_idx(size_t) override
    {
      return std::nullopt;
    }

    std::unique_ptr<AbstractCommittedLedgerPrefixReader>
    open_committed_ledger_prefix(size_t, size_t) override
    {
      return nullptr;
    }

    size_t get_init_idx() override
    {
      return 0;
    }

    void shutdown() override {}

    size_t reads = 0;
  };

  struct StubFrontend : RpcHandler
  {
    void set_cmd_forwarder(std::shared_ptr<AbstractForwarder>) override {}

    void open() override {}

    bool is_open() override
    {
      return true;
    }

    void set_consensus_and_history(kv::Consensus*, kv::TxHistory*) override {}

    void process(std::shared_ptr<RpcContextImpl>) override {}
  };

  const std::string initdata = "version = \"0.1.0\"\nalgorithm = \"sha384\"\n";

  void bind_to_initdata(nlohmann::json& verdict)
  {
    verdict["claims"]["config_id"] =
      ccf::ds::to_hex(crypto::make_hash_provider()->hash(
        reinterpret_cast<const uint8_t*>(initdata.data()),
        initdata.size(),
        crypto::MDType::SHA384));
  }

  // One attempt to create a node on TDX.
  struct Launch : Fixture
  {
    std::filesystem::path dir;
    CCFConfig config;
    std::shared_ptr<StubLedger> ledger = std::make_shared<StubLedger>();

    Launch()
    {
      pal::platform = pal::Platform::TDX;
      edit_verdict = bind_to_initdata;

      dir = std::filesystem::temp_directory_path() /
        fmt::format("tdx_admission_test.{}", ::getpid());
      std::filesystem::create_directories(dir / "snapshots");
      files::dump(initdata, dir / "initdata.toml");
      files::dump(
        crypto::create_self_signed_cert(
          crypto::make_ec_key_pair(),
          "CN=Service",
          {},
          ccf::ds::to_x509_time_string(std::chrono::system_clock::now()),
          1)
          .str(),
        dir / "service_cert.pem");

      config.attestation.tdx_collateral_bundle_dir = "unused";
      config.attestation.tdx_collateral_syncer_pubkey = std::string(64, '0');
      config.attestation.tdx_initdata_file = dir / "initdata.toml";
      config.node_certificate.subject_name = "CN=Node";
      config.snapshots.directory = dir / "snapshots";
      config.command.service_certificate_file = dir / "service_cert.pem";
      config.command.recover.previous_service_identity_file =
        dir / "service_cert.pem";
      config.command.start.service_subject_name = "CN=Service";
    }

    ~Launch()
    {
      std::filesystem::remove_all(dir);
    }

    // The error that creating the node ended with, if any.
    std::string create(StartType type)
    {
      NetworkState network;
      network.ledger_secrets = std::make_shared<LedgerSecrets>();
      StubRuntime runtime;
      auto sessions = std::make_shared<StubSessions>();
      auto rpc_map = std::make_shared<RPCMap>();
      rpc_map->register_frontend<ActorsType::nodes>(
        std::make_shared<StubFrontend>());
      NodeState node(
        std::make_shared<StubTransport>(),
        network,
        sessions,
        crypto::CurveID::SECP384R1,
        runtime,
        ledger);
      node.initialize(
        config.consensus,
        rpc_map,
        sessions,
        std::make_shared<CommitCallbackSubsystem>(),
        std::make_shared<SignatureCacheSubsystem>(),
        config.ledger_signatures.tx_count,
        config.ledger_signatures.delay.count_ms(),
        tasks::get_main_job_board(),
        std::chrono::milliseconds(10));

      std::string error;
      try
      {
        node.create(type, config);
      }
      catch (const std::exception& e)
      {
        error = e.what();
      }
      node.shutdown();
      return error;
    }
  };

  constexpr auto npos = std::string::npos;

  const auto start_types = {
    StartType::Start, StartType::Join, StartType::Recover};
}

TEST_CASE_FIXTURE(Launch, "A node with its own initdata launches")
{
  CHECK(create(StartType::Start) == "");
  // The checks are done when the node sends its first join request, which needs
  // an HTTP client that this test does not have.
  CHECK(
    create(StartType::Join) ==
    "CurlmLibuvContextSingleton instance not initialized");
  CHECK(ledger->reads == 0);
  CHECK(create(StartType::Recover) == "");
  CHECK(ledger->reads == 1);
}

TEST_CASE_FIXTURE(Launch, "A node with another initdata does not launch")
{
  files::dump(initdata + "\n", dir / "initdata.toml");
  for (const auto type : start_types)
  {
    CAPTURE(type);
    CHECK(create(type).find("does not match the attested MRCONFIGID") != npos);
  }
}

TEST_CASE_FIXTURE(
  Launch, "A node with an unknown field in its policy file does not launch")
{
  config.attestation.tdx_policy_file = dir / "policy.json";
  files::dump(
    std::string(R"({"accepted_tcb_statuses": ["UpToDate"]})"),
    dir / "policy.json");
  CHECK(create(StartType::Start) == "");

  files::dump(
    std::string(R"({"accepted_statuses": ["UpToDate"]})"), dir / "policy.json");
  const Log log;
  CHECK(create(StartType::Start) != "");
  CHECK(log.text.find("accepted_statuses") != npos);
}

TEST_CASE_FIXTURE(Launch, "A debug TD does not launch")
{
  edit_verdict = [](nlohmann::json& v) {
    bind_to_initdata(v);
    v["claims"]["debug"] = true;
  };
  for (const auto type : start_types)
  {
    CAPTURE(type);
    CHECK(create(type) == "Failed to extract code id from quote");
  }
}

TEST_CASE_FIXTURE(Launch, "Sealing recovery is refused on TDX")
{
  config.sealing_recovery.emplace();
  for (const auto type : start_types)
  {
    CAPTURE(type);
    CHECK(
      create(type) ==
      "Sealing ledger secrets is only supported on SEV-SNP platforms, but "
      "this node is running on TDX");
  }
}

TEST_CASE_FIXTURE(
  Launch, "A node does not launch if libtav cannot give it a quote")
{
  for (const auto code : error_codes)
  {
    CAPTURE(code);
    generate_code = code;
    CHECK(create(StartType::Start).find("quote generation failed") != npos);
    generate_code.reset();

    export_code = code;
    CHECK(
      create(StartType::Start).find("could not export the collateral") != npos);
    export_code.reset();
  }
}

// What governance shows of a TDX node, against the published schema.
TEST_CASE_FIXTURE(Fixture, "The governance API follows its schema")
{
  const auto schema = files::slurp_json(GOV_SCHEMA).at("definitions");
  const auto names = [](const nlohmann::json& object) {
    std::set<std::string> result;
    for (const auto& [name, _] : object.items())
    {
      result.insert(name);
    }
    return result;
  };

  NodeInfo node;
  node.quote_info = sample_quote();
  kv::Store store;
  auto tx = store.create_read_only_tx();
  const auto quote_info =
    gov::endpoints::produce_node_description(
      NodeId("node"),
      node,
      tx.ro<NodeEndorsedCertificates>(Tables::NODE_ENDORSED_CERTIFICATES))
      .quote_info;

  const auto& quote_schema = schema.at("ServiceState.TdxQuoteInfo");
  auto expected = names(quote_schema.at("properties"));
  expected.insert("format");
  CHECK(names(quote_info) == expected);
  CHECK(quote_info.at("format") == quote_schema.at("x-ms-discriminator-value"));
  CHECK(quote_info.at("quote") == crypto::b64_from_raw(node.quote_info.quote));
  CHECK(
    quote_info.at("endorsements") ==
    crypto::b64_from_raw(node.quote_info.endorsements));

  const auto& tuple_schema = schema.at("ServiceState.TdxJoinPolicy")
                               .at("properties")
                               .at("runtimeMeasurements")
                               .at("items");
  CHECK(std::regex_match(
    tdx_runtime_measurements_key(pal::tdx::verify(node.quote_info)).value(),
    std::regex(tuple_schema.at("pattern").get<std::string>())));

  // Fields that have their default value are left out.
  const nlohmann::json policy = TdxTcbPolicy{17, {"OutOfDate"}, "early"};
  CHECK(
    names(policy) ==
    names(schema.at("ServiceState.TdxTcbPolicy").at("properties")));
}

// A node whose configuration identity is not registered can join if a
// transparent statement endorses it and the network's join policy accepts the
// statement.
namespace
{
  // Knows one service key, valid for every transaction.
  struct StubIdentity : NetworkIdentitySubsystemInterface
  {
    std::unique_ptr<NetworkIdentity> identity;
    crypto::ECPublicKeyPtr key;

    StubIdentity(crypto::ECPublicKeyPtr key_) : key(std::move(key_)) {}

    const std::unique_ptr<NetworkIdentity>& get() override
    {
      return identity;
    }

    FetchStatus endorsements_fetching_status() const override
    {
      return FetchStatus::Done;
    }

    std::optional<CoseEndorsementsChain> get_cose_endorsements_chain(
      SeqNo) const override
    {
      return std::nullopt;
    }

    crypto::ECPublicKeyPtr get_trusted_identity_for(SeqNo) const override
    {
      return key;
    }

    TrustedKeys get_trusted_keys() const override
    {
      return {{1, key}};
    }
  };
}

TEST_CASE_FIXTURE(
  Fixture, "A transparent statement endorses a 48-byte configuration identity")
{
  edit_verdict = [](nlohmann::json& v) {
    bind_to_node_key(v);
    bind_to_initdata(v);
  };
  const std::filesystem::path dir = TDX_STATEMENT_DIR;
  const auto quote = sample_quote();
  Registered registered(pal::tdx::verify(quote));
  REQUIRE(registered.config_id.size() == 48);
  registered.config_id = flipped(registered.config_id);
  registered.node_join_policy = R"(export function apply(statements) {
    return statements.length === 1 && statements[0].receipts.length === 1;
  })";
  const auto service =
    std::make_shared<StubIdentity>(crypto::make_ec_public_key(
      crypto::make_verifier(files::slurp(dir / "service_cert.pem"))
        ->public_key_pem()));
  const auto statement = files::slurp(dir / "statement.cose");
  const auto refused = Result::FailedInvalidHostData;

  CHECK(admit(quote, registered) == refused);
  CHECK(
    admit(quote, registered, node_key, statement, service) == Result::Verified);

  SUBCASE("Its first 32 bytes are not enough")
  {
    const auto short_statement = files::slurp(dir / "statement_32_bytes.cose");
    CHECK(
      admit(quote, registered, node_key, short_statement, service) == refused);
  }

  SUBCASE("Another configuration identity")
  {
    edit_verdict = [](nlohmann::json& v) {
      bind_to_node_key(v);
      bind_to_initdata(v);
      auto& config_id = v["claims"]["config_id"].get_ref<std::string&>();
      config_id.back() = config_id.back() == '0' ? '1' : '0';
    };
    CHECK(admit(quote, registered, node_key, statement, service) == refused);
  }

  SUBCASE("A receipt from another service")
  {
    const auto other = std::make_shared<StubIdentity>(
      crypto::make_ec_public_key(crypto::make_ec_key_pair()->public_key_pem()));
    CHECK(admit(quote, registered, node_key, statement, other) == refused);
  }

  SUBCASE("The join policy refuses it")
  {
    registered.node_join_policy = R"(export function apply() { return "No"; })";
    CHECK(admit(quote, registered, node_key, statement, service) == refused);
  }

  SUBCASE("No join policy")
  {
    registered.node_join_policy.reset();
    CHECK(admit(quote, registered, node_key, statement, service) == refused);
  }
}

// What an application gets from verifyTdxAttestation(). The names are those of
// TdxAttestationResult in js/ccf-app/src/global.ts.
TEST_CASE_FIXTURE(Fixture, "JavaScript applications can verify a quote")
{
  js::core::Context ctx(js::TxAccess::APP_RO);
  ctx.add_extension(
    std::make_shared<js::extensions::TdxAttestationExtension>());
  auto verify = ctx.get_exported_function(
    "export function verify(quote, endorsements) { return JSON.stringify("
    "tdx_attestation.verifyTdxAttestation(quote, endorsements)); }",
    "verify",
    "/verify.js");
  const auto call = [&](const QuoteInfo& quote) {
    return ctx.call_with_rt_options(
      verify,
      {ctx.new_array_buffer_copy(quote.quote),
       ctx.new_array_buffer_copy(quote.endorsements)},
      std::nullopt,
      js::core::RuntimeLimitsPolicy::NONE);
  };

  auto quote = sample_quote();
  const auto verdict = pal::tdx::verify(quote);
  const auto result = call(quote);
  REQUIRE_FALSE(result.is_exception());
  std::vector<std::string> rtmrs;
  for (const auto& rtmr : verdict.runtime_measurements)
  {
    rtmrs.push_back(ccf::ds::to_hex(rtmr));
  }
  const nlohmann::json expected = {
    {"launch_measurement", verdict.launch_measurement.hex_str()},
    {"config_id", verdict.config_id.hex_str()},
    {"report_data", ccf::ds::to_hex(verdict.report_data)},
    {"runtime_measurements", rtmrs},
    {"tcb_status", "UpToDate"},
    {"tcb_channel", "standard"},
    {"fmspc", "b0c06f000000"},
    {"tcb_evaluation_data_number", 17},
    {"advisory_ids", nlohmann::json::array()}};
  CHECK(nlohmann::json::parse(ctx.to_str(result).value()) == expected);

  auto nested = quote;
  const auto endorsements = nested_endorsements(350'000);
  nested.endorsements.assign(endorsements.begin(), endorsements.end());
  CHECK(call(nested).is_exception());

  quote.quote.resize(100);
  CHECK(call(quote).is_exception());
}

// The endpoints that create a service and let a node join it, on a node whose
// quote is the sample.
namespace
{
  struct Service : Bundle
  {
    struct Operation : StubNodeOperation
    {
      NetworkState network;
      StubRuntime runtime;
      NodeState node{
        std::make_shared<StubTransport>(),
        network,
        std::make_shared<StubSessions>(),
        crypto::CurveID::SECP384R1,
        runtime,
        std::make_shared<StubLedger>()};
      RecoveryDecisionProtocolSubsystem protocol{&node};

      bool is_in_initialised_state() const override
      {
        return true;
      }

      RecoveryDecisionProtocolSubsystem& recovery_decision_protocol() override
      {
        return protocol;
      }

      // As NodeState::verify_quote
      QuoteVerificationResult verify_quote(
        kv::ReadOnlyTx& tx,
        const QuoteInfo& quote_info,
        const std::vector<uint8_t>& expected_node_public_key_der,
        pal::PlatformAttestationMeasurement& measurement,
        const std::optional<std::vector<uint8_t>>& code_transparent_statement,
        std::shared_ptr<NetworkIdentitySubsystemInterface>
          network_identity_subsystem) override
      {
        return AttestationProvider::verify_quote_against_store(
          tx,
          quote_info,
          expected_node_public_key_der,
          measurement,
          code_transparent_statement,
          network_identity_subsystem);
      }
    };

    struct Context : AbstractNodeContext
    {
      NodeId node_id;

      Context()
      {
        install_subsystem(std::make_shared<Operation>());
        install_subsystem(std::make_shared<StubGovernanceEffects>());
        install_subsystem(std::make_shared<StubNodeStateCache>());
      }

      NodeId get_node_id() const override
      {
        return node_id;
      }
    };

    NetworkState network;
    Context context;
    std::unique_ptr<NodeRpcFrontend> frontend;
    crypto::ECKeyPairPtr key = crypto::make_ec_key_pair();
    std::string valid_from = ccf::ds::to_x509_time_string(
      std::chrono::system_clock::now() - std::chrono::hours(1));
    std::string valid_to = crypto::compute_cert_valid_to_string(valid_from, 1);

    Service()
    {
      network.tables->set_encryptor(std::make_shared<kv::NullTxEncryptor>());
      network.identity = std::make_unique<NetworkIdentity>(
        "CN=Service",
        crypto::service_identity_curve_choice,
        crypto::MLDSAParameterSet::ML_DSA_65,
        valid_from,
        1);
      network.ledger_secrets = std::make_shared<LedgerSecrets>();
      network.ledger_secrets->init();
      context.node_id = compute_node_id_from_kp(key);
      frontend = std::make_unique<NodeRpcFrontend>(network, context);
      frontend->open();
    }

    std::pair<int, std::string> post(
      const std::string& path,
      const nlohmann::json& body,
      const crypto::ECKeyPairPtr& caller)
    {
      ::http::Request request("/" + path, HTTP_POST);
      const auto serialised = body.dump();
      request.set_body(serialised);
      auto session = std::make_shared<SessionContext>(
        InvalidSessionId,
        caller->self_sign("CN=Node", valid_from, valid_to).raw());
      auto ctx = make_rpc_context(session, request.build_request());
      frontend->process(ctx);
      const auto& response = ctx->get_response_body();
      return {
        ctx->get_response_status(),
        std::string(response.begin(), response.end())};
    }

    std::pair<int, std::string> create()
    {
      CreateNetworkNodeToNode::In in;
      in.node_id = context.node_id;
      in.certificate_signing_request = key->create_csr("CN=Node");
      in.node_endorsed_certificate =
        key->self_sign("CN=Node", valid_from, valid_to);
      in.public_key = key->public_key_pem();
      in.service_cert = network.identity->cert;
      in.pq_service_cert = network.identity->pq_cert;
      in.quote_info = sample_quote();
      in.public_encryption_key = key->public_key_pem();
      in.measurement = sample_measurement;
      in.tdx_initdata = initdata;
      in.create_txid = {2, 1};
      in.genesis_info = CreateNetworkNodeToNode::GenesisInfo{
        {}, "", {0, ConsensusType::CFT, std::nullopt}};
      return post("create", in, key);
    }

    // Whether a node with the sample's quote and its own bundle can join.
    std::pair<int, std::string> join(
      const std::string& address,
      const std::function<void(nlohmann::json&)>& edit = nullptr,
      const std::string& endorsements = "")
    {
      const auto joiner = crypto::make_ec_key_pair();
      edit_verdict = [&edit,
                      der = joiner->public_key_der()](nlohmann::json& verdict) {
        auto report_data = crypto::Sha256Hash(der).hex_str();
        report_data.resize(128, '0');
        verdict["claims"]["report_data"] = report_data;
        if (edit != nullptr)
        {
          edit(verdict);
        }
      };
      JoinNetworkNodeToNode::In in;
      in.node_info_network.node_to_node_interface.published_address = address;
      in.quote_info = sample_quote();
      in.quote_info.endorsements.assign(
        endorsements.begin(), endorsements.end());
      in.public_encryption_key = joiner->public_key_pem();
      in.mldsa_supported = crypto::mldsa_supported();
      const auto response = post("join", in, joiner);
      edit_verdict = nullptr;
      return response;
    }

    const pal::PlatformAttestationMeasurement sample_measurement =
      pal::tdx::verify(sample_quote()).launch_measurement;
  };
}

TEST_CASE_FIXTURE(
  Service, "Creating a service registers the values of its first node")
{
  const auto verdict = pal::tdx::verify(sample_quote());
  const auto [status, body] = create();
  INFO(body);
  REQUIRE(status == HTTP_STATUS_OK);

  auto tx = network.tables->create_read_only_tx();
  CHECK(tx.ro<TdxMeasurements>(Tables::NODE_TDX_MEASUREMENTS)
          ->has(pal::TdxAttestationMeasurement(verdict.launch_measurement)));
  CHECK(
    tx.ro<TdxConfigIdMap>(Tables::NODE_TDX_CONFIG_ID)
      ->get(pal::TdxConfigId(verdict.config_id.data)) == initdata);
  const auto& rtmrs = verdict.runtime_measurements;
  CHECK(tx.ro<TdxRuntimeMeasurements>(Tables::NODE_TDX_RUNTIME_MEASUREMENTS)
          ->has(fmt::format(
            "{}:{}:{}:{}",
            verdict.launch_measurement.hex_str(),
            ccf::ds::to_hex(rtmrs[0]),
            ccf::ds::to_hex(rtmrs[1]),
            ccf::ds::to_hex(rtmrs[2]))));
}

TEST_CASE_FIXTURE(
  Service, "A second node joins only with the RTMR0 of the first")
{
  REQUIRE(create().first == HTTP_STATUS_OK);
  {
    auto tx = network.tables->create_tx();
    tx.rw<TdxTcbPolicyMap>(Tables::TDX_TCB_POLICIES)
      ->put("", {17, {}, "standard"});
    REQUIRE(tx.commit() == kv::CommitResult::SUCCESS);
  }

  const auto [status, body] =
    join("first.example:8081", [](nlohmann::json& verdict) {
      verdict["claims"]["runtime_measurements"][0] = std::string(96, '1');
    });
  CHECK(status == HTTP_STATUS_UNAUTHORIZED);
  CHECK(body.find("Quote does not contain known enclave measurement") != npos);

  CHECK(join("first.example:8081").first == HTTP_STATUS_OK);
}

TEST_CASE_FIXTURE(
  Service, "A service is not created if its first node's values are missing")
{
  verify_code = TAV_ERR_VERIFY;
  const auto [status, body] = create();
  CHECK(status == HTTP_STATUS_INTERNAL_SERVER_ERROR);
  CHECK(body.find("attestation verification failed") != npos);

  auto tx = network.tables->create_read_only_tx();
  CHECK_FALSE(tx.ro(network.service)->get().has_value());
  CHECK_FALSE(tx.ro(network.nodes)->has(context.node_id));
}

TEST_CASE_FIXTURE(Service, "Deeply nested endorsements are refused")
{
  REQUIRE(create().first == HTTP_STATUS_OK);
  for (const size_t depth : {100, 20'000, 350'000})
  {
    CAPTURE(depth);
    CHECK(
      join("first.example:8081", nullptr, nested_endorsements(depth)).first ==
      HTTP_STATUS_UNAUTHORIZED);
  }
}

TEST_CASE_FIXTURE(Service, "No node joins on an expired bundle")
{
  REQUIRE(create().first == HTTP_STATUS_OK);
  {
    auto tx = network.tables->create_tx();
    tx.rw<TdxTcbPolicyMap>(Tables::TDX_TCB_POLICIES)
      ->put("", {17, {}, "standard"});
    REQUIRE(tx.commit() == kv::CommitResult::SUCCESS);
  }

  set_policy(policy_with_window("collateral_expiry", {"UpToDate"}));
  const auto [status, body] = join("first.example:8081");
  INFO(body);
  CHECK(status == HTTP_STATUS_OK);

  verification_time = expires_at + one_day;
  CHECK(join("second.example:8081").first == HTTP_STATUS_UNAUTHORIZED);
}

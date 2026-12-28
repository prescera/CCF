// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

// Which TDX nodes may start and join. The code under test is the node's own:
// pal::tdx::verify(), which verifies a quote, and NodeState::create(), which a
// node runs at Start, Join and Recover.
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
#include "ccf/node/quote.h"
#include "ccf/pal/attestation_tdx.h"
#include "ccf/service/tables/tdx_config_id.h"
#include "ccf/service/tables/tdx_tcb_policy.h"
#include "crypto/certs.h"
#include "ds/files.h"
#include "kv/null_encryptor.h"
#include "kv/store.h"
#include "node/node_state.h"
#include "node/rpc/member_frontend.h"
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

namespace
{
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

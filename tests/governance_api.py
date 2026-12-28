# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import hashlib

import infra.clients
import infra.network
import infra.proposal
import suite.test_requirements as reqs
from loguru import logger as LOG  # type: ignore


@reqs.description("Check that TypeSpec-defined service_state interface is available")
def test_api_service_state(network, args):
    primary, _ = network.find_primary()

    # The network validator may be loaded with a dated schema, while these two
    # requests deliberately exercise the unversioned and latest APIs.
    with primary.client() as unversioned_client:
        unversioned_service_info = unversioned_client.get(
            "/gov/service/info", validate_openapi=False
        )
        assert unversioned_service_info.status_code == 200, unversioned_service_info

    with primary.api_versioned_client(
        api_version=infra.clients.API_VERSION_LATEST
    ) as latest_client:
        latest_service_info = latest_client.get(
            "/gov/service/info", validate_openapi=False
        )
        assert latest_service_info.status_code == 200, latest_service_info
        assert latest_service_info.body.json() == unversioned_service_info.body.json()

    with primary.api_versioned_client(api_version=args.gov_api_version) as c:
        selected_service_info = c.get("/gov/service/info")
        assert selected_service_info.status_code == 200, selected_service_info

        LOG.info("/gov/service/join-policy endpoint")
        r = c.get("/gov/service/join-policy")
        assert r.status_code == 200, r
        assert set(r.body.json()) == {"sgx", "snp", "tdx", "virtual"}

        LOG.info("/gov/service/jwk endpoint")
        r = c.get("/gov/service/jwk")
        assert r.status_code == 200, r
        assert set(r.body.json()) == {"issuers", "keys", "caCertBundles"}

        LOG.info("/gov/members/state-digests/{memberId} endpoint")
        member_id = network.consortium.members[0].service_id
        r = c.get(f"/gov/members/state-digests/{member_id}")
        assert r.status_code == 200, r
        assert r.body.json()["memberId"] == member_id

        LOG.info("/gov/service/members* endpoints")
        r = c.get("/gov/service/members")
        assert r.status_code == 200, r
        body = r.body.json()
        member_infos = {}
        for member in body["value"]:
            assert member["status"] == "Active", member
            assert member["certificate"].startswith(
                "-----BEGIN CERTIFICATE-----"
            ), member
            member_infos[member["memberId"]] = member

        for member_id, member_info in member_infos.items():
            r = c.get(f"/gov/service/members/{member_id}")
            assert r.status_code == 200, r
            body = r.body.json()
            assert body == member_info

        LOG.info("/gov/service/users* endpoints")
        r = c.get("/gov/service/users")
        assert r.status_code == 200, r
        body = r.body.json()
        user_infos = {}
        for user in body["value"]:
            assert user["certificate"].startswith("-----BEGIN CERTIFICATE-----"), user
            user_infos[user["userId"]] = user

        for user_id, user_info in user_infos.items():
            r = c.get(f"/gov/service/users/{user_id}")
            assert r.status_code == 200, r
            body = r.body.json()
            assert body == user_info

        LOG.info("/gov/service/nodes* endpoints")
        r = c.get("/gov/service/nodes")
        assert r.status_code == 200, r
        body = r.body.json()
        node_infos = {}
        for node in body["value"]:
            assert node["status"] == "Trusted", node
            assert node["certificate"].startswith("-----BEGIN CERTIFICATE-----"), node
            assert node["retiredCommitted"] is False, node
            node_infos[node["nodeId"]] = node

        for node_id, node_info in node_infos.items():
            r = c.get(f"/gov/service/nodes/{node_id}")
            assert r.status_code == 200, r
            body = r.body.json()
            assert body == node_info

        LOG.info(
            "Sanity check - these ID namespaces are distinct, and the endpoints return sensible 404s"
        )
        member_id = next(iter(member_infos.keys()))
        user_id = next(iter(user_infos.keys()))
        node_id = next(iter(node_infos.keys()))

        for uri in [
            # /gov/service/members/{id}
            f"/gov/service/members/{user_id}",
            f"/gov/service/members/{node_id}",
            # /gov/service/users/{id}
            f"/gov/service/users/{member_id}",
            f"/gov/service/users/{node_id}",
            # /gov/service/nodes/{id}
            f"/gov/service/nodes/{user_id}",
            f"/gov/service/nodes/{member_id}",
        ]:
            r = c.get(uri)
            assert r.status_code == 404, r

        LOG.info("Confirm that all expected values were returned")
        local_members = network.consortium.members
        assert len(local_members) == len(member_infos)
        for local_member in local_members:
            assert local_member.service_id in member_infos
            member_info = member_infos[local_member.service_id]
            assert local_member.cert == member_info["certificate"]

        local_users = network.users
        assert len(local_users) == len(user_infos)
        for local_user in local_users:
            assert local_user.service_id in user_infos
            user_info = user_infos[local_user.service_id]
            with open(local_user.cert_path) as local_cert_file:
                local_cert = local_cert_file.read()
            assert local_cert == user_info["certificate"]

        local_nodes = network.nodes
        assert len(local_nodes) == len(node_infos)
        for local_node in local_nodes:
            assert local_node.node_id in node_infos

    return network


def assert_action_refused(network, primary, action, **action_args):
    proposal_body, _ = network.consortium.make_proposal(action, **action_args)
    try:
        network.consortium.get_any_active_member().propose(primary, proposal_body)
    except infra.proposal.ProposalNotCreated:
        return
    raise AssertionError(f"{action} was accepted with {action_args}")


def get_tdx_join_policy(primary, args):
    with primary.api_versioned_client(api_version=args.gov_api_version) as c:
        r = c.get("/gov/service/join-policy")
        assert r.status_code == 200, r
        return r.body.json()["tdx"]


@reqs.description(
    "Register and retire an Intel TDX (MRTD, RTMR0, RTMR1, RTMR2) tuple by governance"
)
def test_tdx_runtime_measurements(network, args):
    # Admission itself needs a real TDX quote; this covers the governance half,
    # which runs on any platform.
    primary, _ = network.find_primary()
    mrtd = "a1" * 48
    rtmrs = {"rtmr0": "b2" * 48, "rtmr1": "c3" * 48, "rtmr2": "d4" * 48}
    complete = {"measurement": mrtd, **rtmrs}
    key = ":".join(complete.values())

    def registered():
        return get_tdx_join_policy(primary, args)["runtimeMeasurements"]

    assert key not in registered()

    network.consortium.add_tdx_runtime_measurements(primary, mrtd, **rtmrs)
    assert key in registered()

    # Malformed tuples are refused when proposed: short, non-hex, uppercase
    # (the table is keyed by lowercase hex) and incomplete.
    for name, value in complete.items():
        without = {k: v for k, v in complete.items() if k != name}
        for bad in (
            {**complete, name: value[:-2]},
            {**complete, name: "zz" * 48},
            {**complete, name: value.upper()},
            without,
        ):
            for action in (
                "add_tdx_runtime_measurements",
                "remove_tdx_runtime_measurements",
            ):
                assert_action_refused(network, primary, action, **bad)

    # Only the tuple with the same RTMR0 is removed.
    other_size = {**rtmrs, "rtmr0": "e5" * 48}
    network.consortium.remove_tdx_runtime_measurements(primary, mrtd, **other_size)
    assert key in registered()

    network.consortium.remove_tdx_runtime_measurements(primary, mrtd, **rtmrs)
    assert key not in registered()
    return network


@reqs.description("Register an Intel TDX initdata document by governance")
def test_tdx_config_id(network, args):
    primary, _ = network.find_primary()

    initdata = 'version = "0.7.0"\n'
    config_id = hashlib.sha384(initdata.encode()).hexdigest()

    # Another digest is refused, even if only its last digit differs.
    other_config_id = config_id[:-1] + "0"

    for bad in (other_config_id, "00" * 48, config_id.upper(), config_id[:-2]):
        assert_action_refused(
            network, primary, "add_tdx_config_id", config_id=bad, initdata=initdata
        )

    network.consortium.add_tdx_config_id(primary, config_id, initdata)
    assert get_tdx_join_policy(primary, args)["configId"] == {config_id: initdata}

    return network


@reqs.description("Refuse Intel TDX values that are not lowercase hex")
def test_tdx_hex_values(network, args):
    primary, _ = network.find_primary()

    def refused(action, **action_args):
        assert_action_refused(network, primary, action, **action_args)

    for octet in ("zz", "A1", " 1", "!!"):
        digest = octet + "a1" * 47
        ok = "a1" * 48
        refused("add_tdx_measurement", measurement=digest)
        refused("add_tdx_config_id", config_id=digest, initdata="")
        refused(
            "add_tdx_runtime_measurements",
            measurement=ok,
            rtmr0=digest,
            rtmr1=ok,
            rtmr2=ok,
        )
        refused(
            "set_tdx_tcb_policy",
            fmspc=octet + "a1" * 5,
            policy={"minimum_tcb_evaluation_data_number": 20},
        )

    for length in (0, 47, 49):
        refused("add_tdx_measurement", measurement="a1" * length)
    refused("add_tdx_measurement", measurement="a1" * 48 + "\n")

    return network


@reqs.description("Register and retire an Intel TDX launch measurement by governance")
def test_tdx_measurement(network, args):
    primary, _ = network.find_primary()
    measurement = "d4" * 48

    def registered():
        return get_tdx_join_policy(primary, args)["measurements"]

    before = registered()
    assert measurement not in before

    network.consortium.add_tdx_measurement(primary, measurement)
    assert sorted(registered()) == sorted([*before, measurement])

    network.consortium.remove_tdx_measurement(primary, measurement)
    assert registered() == before

    return network


@reqs.description("Set an Intel TDX TCB policy by governance")
def test_tdx_tcb_policy(network, args):
    primary, _ = network.find_primary()
    minimum = "minimum_tcb_evaluation_data_number"

    def policies():
        return get_tdx_join_policy(primary, args)["tcbPolicies"]

    before = policies()
    complete = {
        minimum: 20,
        "accepted_tcb_statuses": ["UpToDate", "SWHardeningNeeded"],
        "tcb_channel": "early",
    }

    # Nodes would read a missing or misspelt field as its default, and cannot
    # read a null.
    for bad in (
        None,
        [],
        "20",
        {},
        {"accepted_tcb_statuses": ["UpToDate"], "tcb_channel": "standard"},
        {"minimum_tcb_evaluation_number": 20},
        {**complete, "accepted_statuses": ["UpToDate"]},
        {**complete, minimum: None},
        {**complete, minimum: "20"},
        {**complete, minimum: 20.5},
        {**complete, minimum: -1},
        {**complete, minimum: 2**32},
        {**complete, "accepted_tcb_statuses": None},
        {**complete, "accepted_tcb_statuses": "UpToDate"},
        {**complete, "accepted_tcb_statuses": [None]},
        {**complete, "accepted_tcb_statuses": ["UpToDate", "SwHardeningNeeded"]},
        {**complete, "accepted_tcb_statuses": ["uptodate"]},
        {**complete, "tcb_channel": None},
        {**complete, "tcb_channel": "Standard"},
    ):
        assert_action_refused(
            network, primary, "set_tdx_tcb_policy", fmspc="", policy=bad
        )
    assert policies() == before

    fmspc = "00a06d080000"
    for policy in (complete, {minimum: 21}):
        network.consortium.set_tdx_tcb_policy(primary, fmspc, policy)
        assert policies() == {**before, fmspc: policy}

    network.consortium.remove_tdx_tcb_policy(primary, fmspc)
    assert policies() == before

    return network


@reqs.description("Check that TypeSpec-defined transactions interface is available")
def test_api_transactions(network, args):
    primary, _ = network.find_primary()

    with primary.api_versioned_client(api_version=args.gov_api_version) as c:
        r = c.get("/gov/service/transactions/commit")
        assert r.status_code == 200, r
        info = r.body.json()
        assert info["status"] == "Committed", r
        tx_id = info["transactionId"]

        r = c.get(f"/gov/service/transactions/{tx_id}")
        assert r.status_code == 200, r
        info = r.body.json()
        assert info["status"] == "Committed", r
        assert info["transactionId"] == tx_id, r

    return network


def run(args):
    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
    ) as network:
        network.start_and_open(args)

        network = test_api_service_state(network, args)
        network = test_api_transactions(network, args)
        network = test_tdx_runtime_measurements(network, args)
        network = test_tdx_config_id(network, args)
        network = test_tdx_hex_values(network, args)
        network = test_tdx_measurement(network, args)
        network = test_tdx_tcb_policy(network, args)

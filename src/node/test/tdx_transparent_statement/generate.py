# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""Make the files in this directory again. See README.md."""

import hashlib
import os
import shutil

import infra.e2e_args
import infra.network
from code_update import register_signed_statement
from infra.crypto import create_signed_statement

# `initdata` in src/node/test/tdx_admission.cpp
INITDATA = b'version = "0.1.0"\nalgorithm = "sha384"\n'

HERE = os.path.dirname(os.path.realpath(__file__))
SAMPLES = os.path.join(HERE, "../../../../samples")


def run(args):
    digest = hashlib.sha384(INITDATA).digest()
    with infra.network.network(args.nodes, args.binary_dir) as network:
        network.start_and_open(args)
        primary, _ = network.find_primary()
        for name, payload in (
            ("statement", digest),
            ("statement_32_bytes", digest[:32]),
        ):
            statement, _ = create_signed_statement(
                payload=payload, sub="Some feed", svn=1, eku="2.999"
            )
            with open(os.path.join(HERE, f"{name}.cose"), "wb") as f:
                f.write(register_signed_statement(primary, statement))
        shutil.copy(os.path.join(network.common_dir, "service_cert.pem"), HERE)


if __name__ == "__main__":
    args = infra.e2e_args.cli_args()
    args.package = "samples/apps/logging/logging"
    args.js_app_bundle = f"{SAMPLES}/apps/logging/js"
    args.constitution = [
        f"{SAMPLES}/constitutions/{name}.js"
        for name in (
            "default/actions",
            "default/validate",
            "default/resolve",
            "default/apply",
            "virtual/virtual_attestation_actions",
        )
    ]
    args.nodes = infra.e2e_args.min_nodes(args, f=0)
    run(args)

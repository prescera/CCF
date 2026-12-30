# Running CCF nodes on Intel TDX

This directory builds this fork of CCF and runs a test network of one or two nodes in Intel TDX trust domains (TDs), as Kata Confidential Containers pods.
It is for engineers who work on the fork's TDX support or operate TDX nodes.
It is not a production deployment.
The manifests keep the ledger in memory and start with one member.

- [What a node checks](#what-a-node-checks)
- [Requirements](#requirements)
- [Build](#build)
- [Collateral](#collateral)
- [Deploy the first node](#deploy-the-first-node)
- [Join a second node](#join-a-second-node)
- [Register measurements before an upgrade](#register-measurements-before-an-upgrade)
- [Verify a quote outside a node](#verify-a-quote-outside-a-node)
- [Troubleshooting](#troubleshooting)

## What a node checks

At startup a node gets a quote from the hardware and verifies it with [tav](https://github.com/prescera/tee-attestation-verifier).
It does not start if verification fails.

When another TDX node asks to join, the quote must be valid and the node must pass four checks.
The members control each of them with a governance action:

| Checked value                                              | Table                                    | Governance action              |
| ---------------------------------------------------------- | ---------------------------------------- | ------------------------------ |
| MRCONFIGID: the pod's configuration (initdata)             | `ccf.gov.nodes.tdx.config_id`            | `add_tdx_config_id`            |
| MRTD: the guest's virtual firmware                         | `ccf.gov.nodes.tdx.measurements`         | `add_tdx_measurement`          |
| (MRTD, RTMR0, RTMR1, RTMR2): the whole guest, see below    | `ccf.gov.nodes.tdx.runtime_measurements` | `add_tdx_runtime_measurements` |
| TCB: the version state of the CPU, firmware and TDX module | `ccf.gov.nodes.tdx.tcb_policies`         | `set_tdx_tcb_policy`           |

Each action has a counterpart that removes an entry: `remove_tdx_config_id`, `remove_tdx_measurement`, `remove_tdx_runtime_measurements` and `remove_tdx_tcb_policy`.
Measurements are 48 bytes in lowercase hex.
`GET /gov/service/join-policy` returns the current values under `tdx`.

The node that creates the service records its own MRCONFIGID, MRTD and tuple, so a second node with the same image, size and configuration needs no proposal for these.
It does need a TCB policy, which no node records.

The members check the first node of a service themselves.
Before they open a new service or submit their recovery shares, they must [verify its quote](#verify-a-quote-outside-a-node) and compare the MRCONFIGID and the `join tuple` with the values that they expect.

**Why RTMR0 is checked.**
RTMR0 measures what the host gives the guest before it boots: the memory map, the firmware's variables, and the ACPI and SMBIOS tables.
ACPI tables carry code that the guest's kernel runs with access to private memory.
Without this check, a host could add a table of its own that reads or changes a node's secrets.
RTMR0 differs with the guest's size, so register a tuple for each memory size and number of vCPUs that your nodes use.
Kata sizes the guest from the pod's limits.

**Why RTMR1 and RTMR2 are checked.**
RTMR1 measures the kernel and RTMR2 its command line, which contains the root hash of the guest image and any debug switch, such as a debug console or `init=`.
Without this check, a host could start an approved configuration on another kernel or command line.

**Debug mode.**
A quote from a TD in debug mode is always refused, because the host can read and change such a TD's memory.
The policy file cannot allow it.

### Set a minimum TCB

Set a TCB policy before the first node joins.
A node is refused if there is neither a policy for its platform nor a default one.

A joining node sends Intel's collateral with its quote.
It cannot forge the collateral, but it can send an older version that has not expired and that still rates its platform as `UpToDate`.
`minimum_tcb_evaluation_data_number` prevents this:

```json
{
  "actions": [
    {
      "name": "set_tdx_tcb_policy",
      "args": {
        "fmspc": "",
        "policy": {
          "minimum_tcb_evaluation_data_number": 20,
          "accepted_tcb_statuses": ["UpToDate"],
          "tcb_channel": "standard"
        }
      }
    }
  ]
}
```

`fmspc` is the platform model that the policy applies to, as 12 hex digits.
An empty string sets the default for all models without their own policy.
If `accepted_tcb_statuses` is empty, only `UpToDate` is accepted.
If `tcb_channel` is not set, it is `standard`.
The channel only catches a node that is configured for the wrong one, because the node declares it and Intel's signed collateral does not contain it.
Rely on the minimum number, which Intel signs.
A node logs the number of its own collateral when it starts.

A node below the minimum is refused with 401 and `Quote TCB version is too low`.
The log of the node that refused it gives both numbers:

```
Intel TDX: node was appraised against TCB evaluation data number 20, below the required minimum 21
```

## Requirements

- A Kubernetes cluster with the RuntimeClass `kata-qemu-tdx`, on a host with TDX and a working Quote Generation Service
- A container registry that the guests can reach, and its CA certificate
- Docker, and [tav](https://github.com/prescera/tee-attestation-verifier) checked out beside this repository, with `tav-cli` built
- Two unused ClusterIP addresses

The files in this directory contain the placeholders `<node-0-ip>` and `<node-1-ip>` for these addresses.
Replace them before you build the image.

| File                    | Address to replace                                                   |
| ----------------------- | -------------------------------------------------------------------- |
| `render.sh`             | None. Set `CLUSTER_IP=<node-0-ip>` when you run it.                  |
| `node-config.json`      | `<node-0-ip>`, four times                                            |
| `node-config-join.json` | `<node-1-ip>` three times, and `<node-0-ip>` in `target_rpc_address` |
| `ccf-tdx-join.yaml`     | `<node-1-ip>` in `clusterIP`                                         |

## Build

Run this from the root of this repository.
The first command checks out the commit of tav that this version of CCF needs.
CMake stops if it finds another one, unless you set `-DTAV_COMMIT`.

```bash
git -C ../tee-attestation-verifier checkout \
  "$(grep -oE '"[0-9a-f]{40}"' cmake/ccf_rs.cmake | tr -d '"')"

docker build -t ccf-build:al3 -f k8s-tdx/Dockerfile.build k8s-tdx/

mkdir -p /path/to/builddir
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/src" -v "$PWD/../tee-attestation-verifier:/tee-attestation-verifier:ro" \
  -v /path/to/builddir:/build \
  -e CARGO_HOME=/build/.cargo -e HOME=/build -w /build ccf-build:al3 \
  sh -c 'cmake -GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF /src && \
         ninja js_generic verify_tdx_attestation'
```

The build directory then contains `js_generic`, the node, and `verify_tdx_attestation`.

- The source must be mounted writable. CMake generates `include/ccf/version.h`, `src/host/config_schema.h` and `src/node/gov/api_schema.h` in it.
- In a `git worktree`, also mount the main repository's `.git` directory at its path on the host, because CMake runs `git describe`.
- To build the TDX unit tests, configure with `-DBUILD_TESTS=ON` and build `tdx_verdict_test`, `tdx_runtime_measurements_test` and `tdx_admission_test`.

## Collateral

Collateral is Intel's data about which platforms are genuine and up to date.
Every node needs a signed bundle with the collateral for its own platform model (FMSPC).
A node adds this collateral to its quote, so the other nodes do not need collateral for its model.

1. Fetch the collateral as described in [tav's documentation](https://github.com/prescera/tee-attestation-verifier/blob/main/docs/architecture.md#collateral).
2. Build the bundle. The command prints the public key that belongs to the signing key.

   ```bash
   tav-cli bundle-build \
     --collateral <FMSPC>=collateral-standard.json \
     --channel standard --out bundle --signing-key "$ED25519_HEX"
   ```

3. Put the public key in `attestation.tdx_collateral_syncer_pubkey` in `node-config.json` and `node-config-join.json`.

Intel's collateral expires after 30 days.
Nodes need collateral that has not expired in three cases: when a node starts, when it joins, and when a service is recovered.
Without it the node does not start, or the other nodes refuse it.
No setting allows expired collateral, so renew the bundle before it expires, and keep a current one ready for a recovery.
A node reads the bundle each time it uses it, so you can replace the bundle without a restart if it is on a volume.
In the image that this page builds, the bundle is part of the image.

A node has these settings for TDX, under `attestation`:

| Setting                        | Required | Meaning                                                                                                                                                                                                                               |
| ------------------------------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tdx_collateral_bundle_dir`    | Yes      | The bundle, or a directory with a symlink `current` to it                                                                                                                                                                             |
| `tdx_collateral_syncer_pubkey` | Yes      | The Ed25519 public key of the bundle's signature, in hex                                                                                                                                                                              |
| `tdx_initdata_file`            | No       | The initdata document of the pod. If set, the node starts only if the document's SHA-384 matches its MRCONFIGID.                                                                                                                      |
| `tdx_policy_file`              | No       | A tav policy in JSON. By default `UpToDate` and `SWHardeningNeeded` are accepted on the `standard` channel. It can only refuse more nodes than the network's TCB policy does. A node does not start if the file has an unknown field. |

Choose the TCB channel deliberately.
Intel publishes new TCB levels on `early` before `standard`, so the same quote can be `UpToDate` on `standard` and `OutOfDate` on `early`.
Use the same channel in the bundle, the policy file and the network's TCB policy.

## Deploy the first node

1. Create the member's keys. The member's private keys stay on your machine. Only `member0_cert.pem` and `member0_enc_pubk.pem` go to the cluster.

   ```bash
   mkdir -p workspace
   (cd workspace && ../python/utils/keygenerator.sh --name member0 --gen-enc-key)
   ```

2. Render the manifest. `render.sh` reads the certificate of the registry's CA from `/etc/docker/certs.d/$REGISTRY/ca.crt`, or from `REGISTRY_CA`, and puts it in the initdata, so that the guest can pull the image. It prints the MRCONFIGID.

   ```bash
   export REGISTRY=<registry host:port>
   IMAGE=$REGISTRY/ccf-tdx:v1 WORKSPACE=$PWD/workspace CLUSTER_IP=<node-0-ip> \
     ./k8s-tdx/render.sh
   ```

   You can also set `NAMESPACE` (default `ccf-tdx`), `RUNTIME_CLASS` (default `kata-qemu-tdx`) and `OUT` (default `k8s-tdx/ccf-tdx.yaml`).

3. Collect the files for the image, with the initdata from the manifest:

   ```bash
   mkdir -p staging/constitution
   cp /path/to/builddir/js_generic staging/cchost
   cp /path/to/builddir/verify_tdx_attestation staging/
   cp samples/constitutions/default/*.js staging/constitution/
   cp -r bundle staging/collateral
   cp k8s-tdx/node-config.json k8s-tdx/node-config-join.json staging/
   grep cc_init_data k8s-tdx/ccf-tdx.yaml | cut -d'"' -f2 | base64 -d | gunzip > staging/initdata.toml
   ```

4. Build and push the image:

   ```bash
   docker build -t $REGISTRY/ccf-tdx:v1 -f k8s-tdx/Dockerfile staging
   docker push $REGISTRY/ccf-tdx:v1
   ```

5. Start the node:

   ```bash
   kubectl create namespace ccf-tdx
   kubectl apply -f k8s-tdx/ccf-tdx.yaml
   kubectl -n ccf-tdx logs -f ccf-tdx
   ```

The log must contain these lines:

```
Intel TDX: collateral bundle /opt/ccf-tdx/collateral
Intel TDX: generated quote, {"tee":"intel_tdx","provider":"configfs-tsm","size":5243}
Initial node attestation ("Intel_TDX_v1"): BAACAIEAAAAA...
Intel TDX: attestation verified. TCB status UpToDate, collateral epoch caller-supplied (standard channel, TCB evaluation data number 20), expires at 1790467219
Created service
Network TLS connections now accepted
```

Clients reach the node at `https://<node-0-ip>:8000`.

**Why the pod has `CAP_SYS_ADMIN`.**
The container needs it to mount configfs, the interface through which it requests a quote.
The capability applies inside the guest VM and gives the host no access to it.

## Join a second node

`ccf-tdx-join.yaml` starts a second TD that joins the first.
[Set a TCB policy](#set-a-minimum-tcb) first.

1. Save the service certificate, which is `service_certificate` in the response of `GET /node/network`, as `service_cert.pem`. Then create the ConfigMap that the pod mounts:

   ```bash
   kubectl -n ccf-tdx create configmap ccf-tdx-service-cert --from-file=service_cert.pem
   ```

2. In `ccf-tdx-join.yaml`, set `clusterIP`, both `image` fields and the annotation `cc_init_data`. Copy the annotation from `ccf-tdx.yaml`. With other initdata, the node has another MRCONFIGID and is refused.
3. Start the node:

   ```bash
   kubectl apply -f k8s-tdx/ccf-tdx-join.yaml
   ```

4. Trust the node with a `transition_node_to_trusted` proposal, if the service is open.

## Register measurements before an upgrade

Do this if a network runs a version of the fork without the `ccf.gov.nodes.tdx.runtime_measurements` table, or one that registers tuples without RTMR0.
The table in its ledger is then empty, or has only tuples that admit no node.
When a node with the new version becomes primary, it refuses every TDX node whose tuple is not registered.
Register the tuple before you start the first new node.
In Nautilus, do this for the Transparency Service and for the KMS, one network after the other.

1. **Add the new actions to the constitution.**
   `add_tdx_runtime_measurements` and `remove_tdx_runtime_measurements` are in `samples/constitutions/default/actions.js`.
   A running network gets them with a `set_constitution` proposal.
   The same is true for every later change of the sample constitution: new nodes do not bring it with them.
   The KMS and the Transparency Service each have a `set-constitution.sh` for this, in `scripts/` and `k8s-tdx/`.

2. **Register the tuple of the guest image that the nodes run on.**
   In Nautilus, take the values from the record of your guest image and size in your deployment's `deploy/guest-images.json` in confidential-inference: `mrtd`, `rtmrs.0`, `rtmrs.1` and `rtmrs.2`.

   ```json
   {
     "actions": [
       {
         "name": "add_tdx_runtime_measurements",
         "args": {
           "measurement": "<mrtd>",
           "rtmr0": "<rtmrs.0>",
           "rtmr1": "<rtmrs.1>",
           "rtmr2": "<rtmrs.2>"
         }
       }
     ]
   }
   ```

   The constitutions of the KMS and the Transparency Service accept this action only with a signed release that names the tuple.
   Add it as `release`, as described in their documentation.

3. **Set a default TCB policy** if the network has none, as described in [Set a minimum TCB](#set-a-minimum-tcb).
   Without one, new nodes refuse every TDX node.

4. **Check the tuple against a running node.**
   Get the quote of a node with `GET /node/quotes/self`, decode it from base64, and run [`verify_tdx_attestation`](#verify-a-quote-outside-a-node).
   The `join tuple` in its output must be in the list `tdx.runtimeMeasurements` of `GET /gov/service/join-policy`.
   If it is not, stop.
   The nodes run on another guest image or size than the one you registered, and new nodes would be refused.

5. **Replace the nodes one at a time.**
   Admit the MRCONFIGID of the new node image, as for every change of the image.
   The RTMRs stay the same if the pod keeps its size, because they measure the guest and not the container.
   Wait until each new node is trusted and has caught up before you retire an old one, so that the network keeps its majority.
   In Nautilus, the ccf-operator does the replacement.

6. **Remove values that are not in use.**
   Every registered value admits nodes until you remove it with `remove_tdx_runtime_measurements` or `remove_tdx_config_id`.
   Do the same after each change of the guest image, its size or the initdata.

To roll back, replace the new nodes with nodes of the old version in the same way.
Nodes of the old version ignore the table.

The tuple limits which nodes can be admitted.
It does not limit who admits them.
By default, the operator member of a Nautilus network can admit a matching node alone, and that node receives the ledger secrets.
With `"operator_mode": "propose"` in the operator's member data, the members vote on each admission.

## Verify a quote outside a node

`verify_tdx_attestation` verifies a quote with the same code as a node.
It needs a bundle for the quote's platform, but no TD and no network.

```bash
verify_tdx_attestation --quote quote.bin --bundle bundle --key <public key of the bundle, hex>
```

It prints the MRTD, `report_data`, MRCONFIGID, RTMR0, RTMR1, RTMR2 and the `join tuple`, and exits with 1 if verification fails.
Optional flags are `--policy <file>`, for a tav policy, and `--expected-measurement <hex>`, which also requires this MRTD.

## Troubleshooting

| Problem                                                                                      | Cause and solution                                                                                                                                                                                                                                                                                                                                        |
| -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The node runs as `Platform::Virtual` in a TD                                                 | `/sys/kernel/config/tsm/report` is missing or not writable, because configfs is not mounted. CCF does not report an error. The manifests mount configfs before they start the node. The image needs `util-linux` for this, because its base image has no `mount`.                                                                                         |
| `kubectl port-forward` does not reach the node                                               | It connects to the pod's network namespace on the host, but the node listens inside the guest VM. Use the ClusterIP. It is fixed so that the node's certificate can contain it.                                                                                                                                                                           |
| `NodeAlreadyExists`, after the node's attestation succeeded                                  | Two nodes publish the same node-to-node address. The default is the bind address, `0.0.0.0:8001`. Set a different `node_to_node_interface.published_address` for each node.                                                                                                                                                                               |
| The second node does not connect                                                             | The service must expose port 8001 (node to node) as well as port 8000.                                                                                                                                                                                                                                                                                    |
| `Quote does not contain known enclave measurement` (401)                                     | The MRTD or the tuple is not registered. If the primary's log contains `Intel TDX: (MRTD, RTMR0, RTMR1, RTMR2) ... is not registered to join this service`, register the tuple in that line, but only if it is the one you expect for your guest image and size. If only RTMR0 differs, and the size is right, the host has given the guest other tables. |
| `No TCB policy is registered for this node's platform, and there is no default` (401)        | [Set a TCB policy](#set-a-minimum-tcb).                                                                                                                                                                                                                                                                                                                   |
| `Quote TCB version is too low` (401)                                                         | The node does not meet the [TCB policy](#set-a-minimum-tcb). The log gives the reason.                                                                                                                                                                                                                                                                    |
| `SHA-384 of the configured initdata document ... does not match the attested MRCONFIGID ...` | `initdata.toml` in the image is not the document in the pod's annotation. Repeat steps 3 to 5 of the deployment.                                                                                                                                                                                                                                          |
| The sandbox does not start, with `timed out connecting to vsock`                             | The guest does not accept the initdata. The `[kbc]` section is required even if you do not use a key broker, and the inline `registry_config` field must not be set. `render.sh` does both correctly.                                                                                                                                                     |

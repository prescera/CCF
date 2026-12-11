# Running CCF nodes as `Platform::TDX`

A reference deployment for exercising this fork's Intel TDX attestation path on
real hardware: two CCF nodes, each in a Kata Confidential Containers Trust
Domain, the second joining the first. It is not a production deployment, and
not intended for upstream; the CCF changes are the deliverable, and this is how
they are exercised.

## What it shows

A CCF node inside a TD detects `Platform::TDX`, produces a hardware quote
through `configfs-tsm`, and verifies that quote itself against a signed Intel
collateral bundle before opening the service:

```
Intel TDX: collateral bundle /opt/ccf-tdx/collateral
Intel TDX: generated quote, {"tee":"intel_tdx","provider":"configfs-tsm","size":5243}
Initial node attestation ("Intel_TDX_v1"): BAACAIEAAAAA...
Intel TDX: attestation verified. TCB status UpToDate, collateral epoch epoch-1
           (standard channel, TCB evaluation data number 20)
Created service
Network TLS connections now accepted
```

## Build

```bash
docker build -t ccf-build:al3 -f k8s-tdx/Dockerfile.build k8s-tdx/

docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/src" -v "$PWD/../tee-attestation-verifier:/tee-attestation-verifier:ro" \
  -v <build dir>:/build \
  -e CARGO_HOME=/build/.cargo -e HOME=/build -w /build ccf-build:al3 \
  sh -c 'cmake -GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF /src && \
         ninja js_generic verify_tdx_attestation'
```

The [tav](https://github.com/prescera/tee-attestation-verifier) checkout is
expected beside this one (`cmake/ccf_rs.cmake`), so it is mounted at `/src/..`.
From a `git worktree`, also mount the main repository's `.git` at its host path:
cmake runs `git describe` for the version.

For the TDX unit tests, configure with `-DBUILD_TESTS=ON` and build
`tdx_verdict_test tdx_runtime_measurements_test`.

`ninja` with no target fails on `tests/perf-system/submitter`, which needs
Apache Arrow: name the targets, or configure with `-DGLIBCXX_DEBUG=ON`.
The source mount must be writable: cmake generates `include/ccf/version.h`,
`src/host/config_schema.h` and `src/node/gov/api_schema.h` in place.

## Collateral bundle

The node appraises quotes against a locally supplied, signed bundle. Intel
collateral is per platform _model_ (FMSPC), not per node, so it is never carried
with the quote. In an air-gapped deployment the bundle arrives over a data
diode.

```bash
tav-cli bundle-build \
  --collateral <FMSPC>=collateral-standard.json \
  --channel standard --out bundle --signing-key "$ED25519_HEX"
```

The printed public key is `SYNCER_PUBKEY` below; `render.sh` puts it in the
nodes' `attestation.tdx_collateral_syncer_pubkey`.

The TCB channel (`standard` or `early`) is a deployment decision that can flip
verdicts on identical hardware: the same quote can be `UpToDate` on `standard`
and `OutOfDate`, with several advisories, on `early`. It lives in the bundle's
policy file and has no safe default.

## Deploy

[`render.sh`](render.sh) renders everything that depends on the deployment,
into `k8s-tdx/out/` (not committed). Its settings come from the environment:

| Variable | Default | What it is |
|---|---|---|
| `SYNCER_PUBKEY` | required | the collateral bundle's signing public key, hex |
| `REGISTRY` | `localhost:5000` | the registry the node image is pulled from |
| `REGISTRY_CA` | `/etc/docker/certs.d/$REGISTRY/ca.crt` | the registry's CA, which the guest must trust; it goes into the initdata |
| `IMAGE` | none | the pushed node image; without it, only the image's files are rendered |
| `WORKSPACE` | none | the directory holding `member0_cert.pem` and `member0_enc_pubk.pem`; needed with `IMAGE` |
| `NAMESPACE` | `ccf-tdx` | the Kubernetes namespace |
| `RUNTIME_CLASS` | `kata-qemu-tdx` | the Kata TDX runtime class |
| `CLUSTER_IP`, `JOIN_CLUSTER_IP` | `10.43.22.61`, `10.43.22.62` | the two nodes' Service addresses: example addresses in k3s's default Service range; pick free ones in your cluster's |
| `OUT_DIR` | `k8s-tdx/out` | where the output goes |

The nodes' configurations are rendered from
[`node-config.template.json`](node-config.template.json) and
[`node-config-join.template.json`](node-config-join.template.json).

```bash
# 1. The consortium's first member. Its private key never enters the cluster;
#    only member0_cert.pem and member0_enc_pubk.pem do. Keep the workspace
#    outside the checkout.
mkdir -p <workspace> && (cd <workspace> && \
  <this checkout>/python/utils/keygenerator.sh --name member0 --gen-enc-key)

# 2. The files the node image carries: initdata.toml and both node configs.
SYNCER_PUBKEY=<hex> ./k8s-tdx/render.sh

# 3. The node image. The staging directory holds cchost and
#    verify_tdx_attestation from the build, constitution/ (validate.js,
#    apply.js, resolve.js, actions.js, from samples/constitutions/default),
#    collateral/ (the bundle), and the contents of k8s-tdx/out/stage.
docker build -t $REGISTRY/ccf-tdx:<tag> -f k8s-tdx/Dockerfile <staging dir>
docker push $REGISTRY/ccf-tdx:<tag>

# 4. The manifests, and the first node.
IMAGE=$REGISTRY/ccf-tdx:<tag> WORKSPACE=<workspace> SYNCER_PUBKEY=<hex> ./k8s-tdx/render.sh
kubectl create namespace ccf-tdx
kubectl apply -f k8s-tdx/out/ccf-tdx.yaml
```

The initdata depends only on the registry CA, so steps 2 and 4 render the same
document. The node refuses to start unless the SHA-384 of its
`initdata.toml` equals the MRCONFIGID in its own quote, so the image and the
pod annotation must carry the same initdata document.

## Two deployment details

**configfs is not mounted in the container.** `tdx_guest` is in `/proc/cpuinfo`
and `/sys/kernel/config` exists but is empty, so `/sys/kernel/config/tsm/report`
(the only way to request a quote) is absent and CCF silently falls back to
`Platform::Virtual`. The container mounts it itself under `CAP_SYS_ADMIN`; see
the comment in `render.sh`. That is privilege inside the guest VM, which is
inside the TEE, so the TD boundary is unaffected. Azure Linux's base image has
no `mount`, so the node image installs `util-linux`.

**`kubectl port-forward` cannot reach a Kata pod.** It dials localhost in the
host network namespace while the listener is inside the guest VM. Use the pinned
Service address, which is why `render.sh` pins it: a known address before
startup can go into the node certificate SANs, so clients verify the service
certificate properly rather than falling back to `-k`.

## Two nodes, and what the join checks

`ccf-tdx-join.yaml` starts a second Trust Domain that joins the first. It needs
the first node's service certificate in a ConfigMap. `GET /node/network` returns
it as `service_certificate`; check the first node's quote before relying on it.

```bash
kubectl -n ccf-tdx create configmap ccf-tdx-service-cert --from-file=service_cert.pem
kubectl apply -f k8s-tdx/out/ccf-tdx-join.yaml
```

```mermaid
sequenceDiagram
  autonumber
  participant J as Joining node (TD)
  participant P as Primary (TD)
  participant KV as Governance tables
  J->>J: SHA-384(initdata.toml) = own MRCONFIGID, or refuse to start
  J->>J: quote with report_data binding its node key
  J->>P: join request: quote, initdata
  P->>P: tav: Intel chain, collateral, TCB status, debug off
  P->>KV: MRTD in tdx.measurements?
  P->>KV: (MRTD, RTMR1, RTMR2) in tdx.runtime_measurements?
  P->>KV: MRCONFIGID in tdx.config_id (and initdata, if sent, hashes to it)?
  P->>KV: TCB evaluation data number at least the tdx.tcb_policies floor?
  P-->>J: Pending node (members or the operator then trust it)
```

The joining node's evidence is checked against the KV in independent steps,
each of which the consortium governs:

| Check                                        | Table                                    | Governance action              |
| -------------------------------------------- | ---------------------------------------- | ------------------------------ |
| MRTD, the launch measurement                 | `ccf.gov.nodes.tdx.measurements`         | `add_tdx_measurement`          |
| (MRTD, RTMR1, RTMR2): firmware, kernel, command line | `ccf.gov.nodes.tdx.runtime_measurements` | `add_tdx_runtime_measurements` |
| MRCONFIGID, the configuration identity       | `ccf.gov.nodes.tdx.config_id`            | `add_tdx_config_id`            |
| Platform currency                            | `ccf.gov.nodes.tdx.tcb_policies`         | `set_tdx_tcb_policy`           |

MRTD measures only the virtual firmware. The guest kernel is measured into
RTMR1, and the kernel command line into RTMR2. The command line carries the
guest image's dm-verity root hash and any debug switch, such as a debug console
or `init=`. So without the RTMR check, a host could boot the approved initdata
on another kernel or command line and the node would still be admitted. A TDX
node joins only if its tuple is registered. An MRTD with no registered tuple
admits no one.

Whatever the collateral bundle's policy file says, a quote from a TD with the
DEBUG attribute set is refused. In a debug TD the host can read and change the
guest's memory, so no policy should be able to admit one.

A second node built from the same image joins with no governance at all,
because the first node records its own MRTD, tuple and MRCONFIGID when it
creates the service.

`GET /gov/service/join-policy` lists the registered tuples under
`tdx.runtimeMeasurements` as `<mrtd>:<rtmr1>:<rtmr2>`, in lowercase hex.

Two addressing details, both of which produce confusing failures:

- **Give each node a distinct `node_to_node_interface.published_address`.**
  It defaults to the bind address, so two nodes both publish `0.0.0.0:8001` and
  the second is rejected with `NodeAlreadyExists`, after its attestation has
  already succeeded, which makes it look like an attestation problem.
- **The Service must expose the node-to-node port**, not just the RPC port.

### The TCB floor

`set_tdx_tcb_policy` exists because on Intel TDX the endorsing collateral
travels _with_ the quote, supplied by the attester. Intel-signed collateral
cannot be forged, but a node could present older, still-valid collateral under
which its own platform still appraises as `UpToDate`. With a floor of
`minimum_tcb_evaluation_data_number: 9999`, a node whose own appraisal says

```
Intel TDX: attestation verified. TCB status UpToDate, collateral epoch
           caller-supplied (standard channel, TCB evaluation data number 20)
```

is still refused by the primary:

```
Intel TDX: node was appraised against TCB evaluation data number 20,
           below the required minimum 9999
-> Join request returned 401: {"code":"InvalidQuote",
   "message":"Quote TCB version is too low"}
```

Lowering the floor to 20 lets the same node join. Without this table the
admission criteria would be whatever each node's own configuration said.

## Upgrading a running network to RTMR admission

Ledgers created before this check have an empty
`ccf.gov.nodes.tdx.runtime_measurements` table. Once a node running the new
binary becomes primary, it refuses every TDX joiner whose tuple is not
registered. So the tuple must be registered on each network before the first
new node starts. With several networks, do the steps on one network at a
time.

1. **Give the constitution the new actions.** `add_tdx_runtime_measurements`
   and `remove_tdx_runtime_measurements` are in
   [`samples/constitutions/default/actions.js`](../samples/constitutions/default/actions.js).
   A network only has them after a `set_constitution` proposal that includes
   them is accepted. An application that keeps its own copy of the actions
   (Nautilus's KMS and Transparency Service do, in their own repositories)
   must take the two actions into that copy and propose it.
2. **Register the tuple of the guest image the nodes run on.** Take the values
   from the guest image's published reference measurements (for Nautilus,
   `deploy/guest-images.json` in the confidential-inference repository), not
   from a running node. Then propose:

   ```json
   {
     "actions": [
       {
         "name": "add_tdx_runtime_measurements",
         "args": {
           "measurement": "<mrtd>",
           "rtmr1": "<rtmrs.1>",
           "rtmr2": "<rtmrs.2>"
         }
       }
     ]
   }
   ```

   The arguments are lowercase hex, 48 bytes each.
3. **Check the registration.** `GET /gov/service/join-policy` should list
   `<mrtd>:<rtmr1>:<rtmr2>` under `tdx.runtimeMeasurements`. Compare it with the
   `join tuple` that `verify_tdx_attestation` prints for a running node's
   quote (`GET /node/quotes/self`, base64-decoded). If they differ, the guest
   image is not the one you measured, so stop: a node with the new binary
   would refuse every joiner.
4. **Replace the nodes one at a time**, by hand or with
   [ccf-operator](https://github.com/prescera/ccf-operator). Admit the new node
   image's MRCONFIGID as for any image update. Its RTMRs do not change,
   because they measure the guest and not the container. Wait for each new
   node to be trusted and caught up before retiring the next old one, so the
   network never drops below a majority. Once the primary runs the new binary,
   a joiner with an unregistered tuple is refused with 401
   `Quote does not contain known enclave measurement`, and the primary's log
   reads `Intel TDX: (MRTD, RTMR1, RTMR2) … is not registered to join this
   service`.
5. **Retire what you no longer run.** After a guest image or initdata change,
   propose `remove_tdx_runtime_measurements` and `remove_tdx_config_id` for the
   values that are no longer in use. A registered value admits nodes until it
   is removed.

To roll back, replace the new nodes with old-binary nodes in the same way. The
registered tuples do no harm to old-binary nodes, which ignore the table.

If an operator member trusts nodes on its own vote (ccf-operator's default),
the operator alone admits a node and that node receives the ledger secret. The
tuple check narrows which nodes can be admitted. With
`"operator_mode": "propose"`, the members vote on each admission, which
narrows who can admit them.

## Verifying a quote outside the node

`verify_tdx_attestation` runs CCF's own PAL against a quote and a bundle, with
no network and no TD required: useful for appraising a node's quote
independently, or for reproducing a verdict later.

```bash
verify_tdx_attestation --quote quote.bin --bundle bundle --key <syncer pubkey hex>
```

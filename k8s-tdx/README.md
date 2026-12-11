# Running a CCF node as `Platform::TDX`

Lab scaffolding for exercising the Intel TDX attestation path on real hardware.
Not a production deployment, and not intended for upstream — the CCF patch
itself is the deliverable; this is how it was verified.

## What it proves

A single CCF node inside a Kata Confidential Containers Trust Domain that
detects `Platform::TDX`, produces a real hardware quote through `configfs-tsm`,
and verifies that quote itself against a signed Intel collateral bundle before
opening the service.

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
  -v /path/to/builddir:/build \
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
Apache Arrow — name the targets, or configure with `-DGLIBCXX_DEBUG=ON`.
The source mount must be writable: cmake generates `include/ccf/version.h`,
`src/host/config_schema.h` and `src/node/gov/api_schema.h` in place.

## Collateral bundle

The node appraises quotes against a locally supplied, signed bundle — Intel
collateral is per platform _model_ (FMSPC), not per node, so it is never carried
with the quote. In an air-gapped deployment the bundle arrives over a data
diode.

```bash
tav-cli bundle-build \
  --collateral <FMSPC>=collateral-standard.json \
  --channel standard --out bundle --signing-key "$ED25519_HEX"
```

The printed public key goes into `attestation.tdx_collateral_syncer_pubkey`.
**The channel is a deployment decision that flips verdicts on identical
hardware**: on this platform the same quote is `UpToDate` on `standard` and
`OutOfDate` (7 advisories) on `early`. It lives in the policy file, and has no
safe default.

## Deploy

```bash
mkdir -p workspace && (cd workspace && \
  /path/to/CCF/python/utils/keygenerator.sh --name member0 --gen-enc-key)

# node image: cchost + constitution + collateral + node-config.json
docker build -t $REGISTRY/ccf-tdx:v4 -f k8s-tdx/Dockerfile <staging dir>
docker push $REGISTRY/ccf-tdx:v4

IMAGE=$REGISTRY/ccf-tdx:v4 WORKSPACE=$PWD/workspace ./k8s-tdx/render.sh
kubectl apply -f k8s-tdx/ccf-tdx.yaml
```

The member **private** key never enters the cluster; only `member0_cert.pem` and
`member0_enc_pubk.pem` do.

## Two things that will bite

**configfs is not mounted in the container.** `tdx_guest` is in `/proc/cpuinfo`
and `/sys/kernel/config` exists but is empty, so `/sys/kernel/config/tsm/report`
— the only way to request a quote — is absent and CCF silently falls back to
`Platform::Virtual`. The container mounts it itself under `CAP_SYS_ADMIN`; see
the comment in `render.sh`. That is privilege inside the guest VM, which is
inside the TEE, so the TD boundary is unaffected. Azure Linux's base image has
no `mount` — the node image installs `util-linux`.

**`kubectl port-forward` cannot reach a Kata pod.** It dials localhost in the
host network namespace while the listener is inside the guest VM. Use the pinned
service ClusterIP, which is why `render.sh` pins it: a known address before
startup can go into the node certificate SANs, so clients verify the service
certificate properly rather than falling back to `-k`.

## Two nodes, and what the join actually checks

`ccf-tdx-join.yaml` starts a second Trust Domain that joins the first. The
joining node's evidence is checked against the KV in three independent steps,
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
  the second is rejected with `NodeAlreadyExists` — after its attestation has
  already succeeded, which makes it look like an attestation problem.
- **The service must expose the node-to-node port**, not just the RPC port.

### The TCB floor is the check worth understanding

`set_tdx_tcb_policy` exists because on Intel TDX the endorsing collateral
travels _with_ the quote, supplied by the attester. Intel-signed collateral
cannot be forged, but a node could present older, still-valid collateral under
which its own platform still appraises as `UpToDate`. Verified on hardware:
with a floor of `minimum_tcb_evaluation_data_number: 9999`, a node whose own
appraisal says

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
new node starts. Do the steps in this order on the Transparency Service network
and the KMS network, one network at a time.

1. **Give the constitution the new actions.** `add_tdx_runtime_measurements`
   and `remove_tdx_runtime_measurements` are in
   `samples/constitutions/default/actions.js`. A network only has them after a
   `set_constitution` proposal that includes them is accepted. The KMS builds
   its constitution from this file with `scripts/build-constitution.py`. The
   Transparency Service keeps its own copy in `app/constitution/actions.js`
   and proposes it with `k8s-tdx/set-constitution.sh`.
2. **Register the tuple of the guest image the nodes run on.** CCF nodes run on
   `kata-qemu-tdx-431`, the `kata-431-plain` guest image. Take its values from
   `deploy/guest-images.json` in the confidential-inference repository, not
   from this README. Then propose:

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
3. **Check the registration.** Compare the registered tuple with the
   `join tuple` that `verify_tdx_attestation` prints for each running node's
   quote (`GET /node/quotes/self` on the node's own address, base64-decoded).
   If they differ, the guest image is not the one you measured, so stop: a
   node with the new binary would refuse every joiner. Nodes still on the old
   binary do not report the table, so until a new node is serving, read the
   tuple back from the accepted proposal
   (`GET /gov/members/proposals/<id>/actions`). Do it straight away: CCF
   deletes completed proposals when the next proposal is created. Once a new
   node has joined, `GET /gov/service/join-policy` on that node's own address
   lists `<mrtd>:<rtmr1>:<rtmr2>` under `tdx.runtimeMeasurements`.
4. **Replace the nodes one at a time with ccf-operator.** Admit the new node
   image's MRCONFIGID as for any image update. Its RTMRs do not change,
   because they measure the guest and not the container. Wait for each new node to be trusted and caught up before
   retiring the next old one, so the network never drops below a majority.
   ccf-operator adds a new node before it retires an old one, and retires the
   primary last, so every replacement joins through an old-binary primary and
   the new check applies only to joiners after the last old node has gone.
   `spec.paused` on the CCFNetwork stops it between replacements if you want
   to check each one. It takes effect at the operator's next pass, which may
   already have started the next joiner. That joiner is not trusted while the
   operator is paused.
   Once the primary runs the new binary, a joiner with an unregistered tuple
   is refused with 401 `Quote does not contain known enclave measurement`,
   and the primary's log reads `Intel TDX: (MRTD, RTMR1, RTMR2) … is not
   registered to join this service`.
5. **Retire what you no longer run.** After a guest image or initdata change,
   propose `remove_tdx_runtime_measurements` and `remove_tdx_config_id` for the
   values that are no longer in use. A registered value admits nodes until it
   is removed.

To roll back, replace the new nodes with old-binary nodes in the same way. The
registered tuples do no harm to old-binary nodes, which ignore the table.

With the operator member's `operator_mode` left at auto-trust, the operator
alone admits a node and that node receives the ledger secret. The tuple check
narrows which nodes can be admitted. `"operator_mode": "propose"`, where the
members vote on each admission, narrows who can admit them. In that mode
each replacement waits for two member votes: `transition_node_to_trusted`
for the new node, then `remove_node` for the one it replaces. The operator
does not track its open proposals, so it proposes the same step again on
each pass until one is accepted. Vote for one, after checking the node id
against the pod the operator started. The duplicates stay open but do
nothing if accepted later: `transition_node_to_trusted` only changes a
Pending node, and a `remove_node` duplicate names the node already retired. The
constitution's limits on operator actions apply only to proposals it passes
alone, so members are the only check on what it proposes in this mode.

## Verifying a quote outside the node

`verify_tdx_attestation` runs CCF's own PAL against a quote and a bundle, with
no network and no TD required — useful for appraising a node's quote
independently, or for reproducing a verdict later.

```bash
verify_tdx_attestation --quote quote.bin --bundle bundle --key <syncer pubkey hex>
```

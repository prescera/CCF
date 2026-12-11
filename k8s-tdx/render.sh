#!/usr/bin/env bash
# Render a two-node CCF network running as Platform::TDX inside Kata
# Confidential Containers Trust Domains: a reference deployment for exercising
# the TDX attestation path on real hardware, not a production deployment.
#
#   SYNCER_PUBKEY=<hex> ./k8s-tdx/render.sh
#       the files the node image carries, in $OUT_DIR/stage
#   IMAGE=<ref> WORKSPACE=<dir> SYNCER_PUBKEY=<hex> ./k8s-tdx/render.sh
#       the same, and the manifests, in $OUT_DIR
#
# Output ($OUT_DIR, default k8s-tdx/out; not committed):
#   stage/initdata.toml           the initdata document; its SHA-384 is the
#                                 nodes' MRCONFIGID
#   stage/node-config.json        the starting node's configuration
#   stage/node-config-join.json   the joining node's configuration
#   ccf-tdx.yaml                  the starting node, its Service, and the
#                                 ConfigMap with member0's public keys
#   ccf-tdx-join.yaml             a second node that joins the first
#
# The initdata depends only on REGISTRY_CA, so rendering before and after the
# image is built gives the same document.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
NAMESPACE=${NAMESPACE:-ccf-tdx}
REGISTRY=${REGISTRY:-localhost:5000}
IMAGE=${IMAGE:-}
RUNTIME_CLASS=${RUNTIME_CLASS:-kata-qemu-tdx}
WORKSPACE=${WORKSPACE:-}
OUT_DIR=${OUT_DIR:-$HERE/out}
REGISTRY_CA=${REGISTRY_CA:-/etc/docker/certs.d/$REGISTRY/ca.crt}
# The public key the collateral bundle is signed with (tav-cli bundle-build
# prints it), 64 hex characters.
SYNCER_PUBKEY=${SYNCER_PUBKEY:?set SYNCER_PUBKEY to the collateral bundle signing public key (hex)}
# Each node's Service address, pinned before the node starts so it can go into
# the node certificate's SANs and the node's published addresses. That lets a
# client verify the service certificate properly instead of falling back to
# -k, and works around `kubectl port-forward`, which cannot reach a Kata pod:
# it dials localhost in the *host* netns while the listener lives inside the
# guest VM. The defaults are example addresses in k3s's default Service range
# (10.43.0.0/16); choose free addresses in your cluster's Service range.
CLUSTER_IP=${CLUSTER_IP:-10.43.22.61}
JOIN_CLUSTER_IP=${JOIN_CLUSTER_IP:-10.43.22.62}

[[ $SYNCER_PUBKEY =~ ^[0-9a-f]{64}$ ]] || { echo "SYNCER_PUBKEY must be 64 lowercase hex characters" >&2; exit 1; }
[ -r "$REGISTRY_CA" ] || { echo "REGISTRY_CA $REGISTRY_CA is not readable" >&2; exit 1; }
mkdir -p "$OUT_DIR/stage"

# The TDX runtime class pulls the image *inside* the guest, so the guest has to
# trust the cluster registry's CA. initdata is the only channel into a TD
# before any container exists. Setting it also sets
# MRCONFIGID = sha384(initdata document), so the registry trust the node booted
# with is itself a measured, attestable property of the TD. The node checks
# its own copy (stage/initdata.toml, in the image) against MRCONFIGID before it
# starts.
#
# Two things fail with no useful diagnostic (sandbox dies with "timed out
# connecting to vsock"): `kbc` is required even with no KBS in use, and the
# inline `registry_config` field must be left alone.
INITDATA_B64=$(REGISTRY_CA="$REGISTRY_CA" INITDATA_OUT="$OUT_DIR/stage/initdata.toml" python3 - <<'PYEOF'
import base64, gzip, hashlib, os, sys, tomllib
ca = open(os.environ["REGISTRY_CA"]).read().strip()
doc = (
    'algorithm = "sha384"\n'
    'version = "0.1.0"\n\n'
    '[data]\n'
    '"cdh.toml" = \'\'\'\n'
    '[kbc]\n'
    'name = "offline_fs_kbc"\n'
    'url = ""\n\n'
    '[image]\n'
    f'extra_root_certificates = ["""\n{ca}\n"""]\n'
    '\'\'\'\n'
)
tomllib.loads(tomllib.loads(doc)["data"]["cdh.toml"])   # fail here, not in the guest
raw = doc.encode()
open(os.environ["INITDATA_OUT"], "wb").write(raw)
print(base64.b64encode(gzip.compress(raw)).decode())
print(f"initdata sha384 (MRCONFIGID) = {hashlib.sha384(raw).hexdigest()}", file=sys.stderr)
PYEOF
)

for name in node-config node-config-join; do
  sed -e "s/__CLUSTER_IP__/$CLUSTER_IP/g" -e "s/__JOIN_CLUSTER_IP__/$JOIN_CLUSTER_IP/g" \
      -e "s/__SYNCER_PUBKEY__/$SYNCER_PUBKEY/g" \
      "$HERE/$name.template.json" > "$OUT_DIR/stage/$name.json"
done
echo "wrote $OUT_DIR/stage: copy it into the node image's staging directory"

if [ -z "$IMAGE" ]; then
  echo "IMAGE not set: no manifests rendered"
  exit 0
fi
[ -n "$WORKSPACE" ] || { echo "set WORKSPACE to the directory holding member0_cert.pem" >&2; exit 1; }

# `awk 1` guarantees a trailing newline; without it a file that lacks one glues
# the next YAML key onto its last line and that key silently disappears.
indent() { awk 1 | sed 's/^/    /'; }

# node NAME IP CONFIG INIT_COMMAND INIT_MOUNT VOLUME
# One node: a Service at its pinned address, and its pod.
node() {
  local name=$1 ip=$2 config=$3 init=$4 initmount=$5 volume=$6
  cat <<EOF
---
apiVersion: v1
kind: Service
metadata:
  name: $name
  namespace: $NAMESPACE
spec:
  clusterIP: $ip
  selector: { app: $name }
  ports:
    - { name: rpc, port: 8000, targetPort: 8000 }
    - { name: n2n, port: 8001, targetPort: 8001 }
---
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $NAMESPACE
  labels: { app: $name }
  annotations:
    io.katacontainers.config.hypervisor.cc_init_data: "$INITDATA_B64"
spec:
  runtimeClassName: $RUNTIME_CLASS
  restartPolicy: Never
  initContainers:
    # cchost writes the service certificate, ledger and snapshots next to its
    # config, and a ConfigMap mount is read-only, so stage into a writable
    # volume first.
    - name: stage
      image: $IMAGE
      command:
        - sh
        - -c
        - |
          set -eux
          mkdir -p /host/ledger /host/snapshots
          $init
          ls -l /host
      volumeMounts:
        - $initmount
        - { name: host, mountPath: /host }
  containers:
    - name: cchost
      image: $IMAGE
      # configfs is not mounted in the container by default, so the kernel's TSM
      # report interface (/sys/kernel/config/tsm/report) -- the only way to ask
      # the TD for a quote -- is invisible and CCF falls back to
      # Platform::Virtual. Mounting it needs CAP_SYS_ADMIN. This is privilege
      # *inside the guest VM*, which is itself inside the TEE, so it does not
      # weaken the TD boundary; the host still cannot see in.
      command:
        - sh
        - -c
        - |
          set -eu
          mount -t configfs none /sys/kernel/config
          test -d /sys/kernel/config/tsm/report
          exec cchost --config /opt/ccf-tdx/$config
      securityContext:
        capabilities:
          add: [SYS_ADMIN]
      workingDir: /host
      ports:
        - { name: rpc, containerPort: 8000 }
        - { name: n2n, containerPort: 8001 }
      volumeMounts:
        - { name: host, mountPath: /host }
      resources:
        # Kata sizes the guest VM from these, so the TD gets what is asked for
        # here and nothing more.
        requests: { cpu: "2", memory: 2Gi }
        limits: { cpu: "2", memory: 4Gi }
  volumes:
    - $volume
    - name: host
      emptyDir: {}
EOF
}

{
cat <<EOF
# GENERATED by k8s-tdx/render.sh -- edit render.sh, not this file.
apiVersion: v1
kind: ConfigMap
metadata:
  name: ccf-tdx-bootstrap
  namespace: $NAMESPACE
data:
EOF
for pem in member0_cert.pem member0_enc_pubk.pem; do
  echo "  $pem: |"
  indent < "$WORKSPACE/$pem"
done
node ccf-tdx "$CLUSTER_IP" node-config.json \
  "cp /bootstrap/member0_cert.pem /bootstrap/member0_enc_pubk.pem /host/" \
  "{ name: bootstrap, mountPath: /bootstrap, readOnly: true }" \
  "{ name: bootstrap, configMap: { name: ccf-tdx-bootstrap } }"
} > "$OUT_DIR/ccf-tdx.yaml"

# The joiner needs the service certificate the first node created: put it in
# the ccf-tdx-service-cert ConfigMap before applying this manifest.
{
echo "# GENERATED by k8s-tdx/render.sh -- edit render.sh, not this file."
node ccf-tdx-2 "$JOIN_CLUSTER_IP" node-config-join.json \
  "cp /svc/service_cert.pem /host/service_cert.pem" \
  "{ name: svc, mountPath: /svc, readOnly: true }" \
  "{ name: svc, configMap: { name: ccf-tdx-service-cert } }"
} > "$OUT_DIR/ccf-tdx-join.yaml"

echo "wrote $OUT_DIR/ccf-tdx.yaml and $OUT_DIR/ccf-tdx-join.yaml"

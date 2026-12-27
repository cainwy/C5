#!/usr/bin/env bash
# Run from a checkout with a fresh, dedicated Fabric test-network.
set -euo pipefail
cd "$(dirname "$0")/../.."
source fabric/network/version-lock.env
export FABRIC_SAMPLES_DIR="$PWD/third_party/fabric-samples"
export PATH="$FABRIC_SAMPLES_DIR/bin:$PATH"
export FABRIC_CFG_PATH="$FABRIC_SAMPLES_DIR/config"
export GOTOOLCHAIN=local
export CC_IMAGE="c5bc-ccaas:$FABRIC_VERSION" CHANNEL="c5lab$(date -u +%y%m%d%H%M%S)" CC_NAME=c5bc
export NETWORK_DIR="$FABRIC_SAMPLES_DIR/test-network"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
art=artifacts/c5_l1_507
for cmd in peer jq openssl docker go sha256sum; do command -v "$cmd" >/dev/null; done
[[ -x "$NETWORK_DIR/network.sh" && -s "$art/vk.bin" && -s "$art/manifest.json" ]]
peer version | grep -F "Version: $FABRIC_VERSION"
[[ "$(go env GOVERSION)" == "go$GO_VERSION" ]]
vk=$(sha256sum "$art/vk.bin" | cut -d' ' -f1)
jq -e --arg vk "$vk" '.sha256_vk == $vk and .L == 1 and .maskctx_len == 507 and .constraints == 891908' "$art/manifest.json" >/dev/null
if docker network inspect "$DOCKER_NETWORK" >/dev/null 2>&1 || docker container inspect c5bc-ccaas >/dev/null 2>&1; then
  echo "Use a fresh test-network. An existing network or chaincode container was found." >&2
  exit 1
fi
mkdir -p ../bin
pin="-X c5full/blockchain/fabric/chaincode/verify.VK=$vk -X c5full/internal/c5/m1.ExecutionDomain=$CHANNEL"
for cmd in onchain b7fix; do
  go build -mod=readonly -trimpath -ldflags "$pin" -o "../bin/$cmd" "./experiments/cmd/$cmd"
done
# Only public verification material and the chaincode enter the image.
ctx=$(mktemp -d)
trap 'rm -f -- "$ctx/cc" "$ctx/vk.bin" "$ctx/manifest.json"; rmdir -- "$ctx"' EXIT
go build -mod=readonly -trimpath -ldflags "$pin" -o "$ctx/cc" ./fabric/chaincode/cmd/cc
cp "$art/vk.bin" "$art/manifest.json" "$ctx/"
docker build -f fabric/ccaas/Dockerfile -t "$CC_IMAGE" "$ctx"
(cd "$NETWORK_DIR" && ./network.sh up createChannel -c "$CHANNEL" -i "$FABRIC_VERSION")
certs=("$NETWORK_DIR"/organizations/peerOrganizations/org1.example.com/users/User1@org1.example.com/msp/signcerts/*.pem)
[[ ${#certs[@]} == 1 && -s "${certs[0]}" ]]
C5_REGISTRAR_SHA256=$(openssl x509 -in "${certs[0]}" -outform DER | sha256sum | cut -d' ' -f1)
export C5_REGISTRAR_SHA256
bash fabric/ccaas/deploy.sh

sed "s/channelName: $CHANNEL_NAME/channelName: $CHANNEL/" caliper/networks/network-local.yaml >caliper/networks/network-run.yaml
echo "Channel $CHANNEL | VK $vk"

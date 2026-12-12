#!/usr/bin/env bash
# Generate a Kubernetes NetworkPolicy / Cilium CIDR deny list from TrapGuard Master Feed (#1264)
set -euo pipefail
FEED="${1:-https://trapguardfirewall.com/feeds/cidr24.txt}"
NS="${2:-default}"
cat <<EOF
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: trapguard-blocklist
  namespace: ${NS}
spec:
  endpointSelector: {}
  ingressDeny:
    - fromCIDR:
EOF
curl -fsSL "$FEED" | grep -vE '^\s*(#|$)' | head -n 250 | while read -r cidr; do
    echo "        - \"${cidr}\""
done

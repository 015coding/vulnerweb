#!/usr/bin/env bash
# Run on the Docker host as root. Prints and applies DOCKER-USER rules.
#   WAF_IP=192.168.x.y ./lab-firewall.sh        (apply)
#   WAF_IP=... ./lab-firewall.sh remove          (undo)
# 1) Containers on the lab edge network cannot reach RFC1918 / link-local (stops SSRF/RCE pivoting to your LAN).
# 2) Published ports 9000/9001 accept connections only from the WAF host.
set -euo pipefail
LAB_NET="${LAB_NET:-172.31.77.0/24}"
WAF_IP="${WAF_IP:?set WAF_IP}"
WEB_PORT="${WEB_PORT:-9000}"; API_PORT="${API_PORT:-9001}"
act="-I"; [ "${1:-}" = "remove" ] && act="-D"
rules=(
  "-s $LAB_NET -d $LAB_NET -j RETURN"
  "-s $LAB_NET -d 10.0.0.0/8 -j DROP"
  "-s $LAB_NET -d 172.16.0.0/12 -j DROP"
  "-s $LAB_NET -d 192.168.0.0/16 -j DROP"
  "-s $LAB_NET -d 169.254.0.0/16 -j DROP"
  "-p tcp -m conntrack --ctorigdstport $WEB_PORT ! -s $WAF_IP -j DROP"
  "-p tcp -m conntrack --ctorigdstport $API_PORT ! -s $WAF_IP -j DROP"
)
# -I puts each rule at the top, so iterate in reverse to keep the listed order
for ((i=${#rules[@]}-1; i>=0; i--)); do r="${rules[$i]}"; echo "iptables $act DOCKER-USER $r"; iptables $act DOCKER-USER $r; done

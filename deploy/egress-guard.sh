#!/usr/bin/env bash
# Host-side isolation for the artex-x worker network.
#
# Workers need public egress (targets, LLM gateway) and the deploy Postgres at
# 172.19.0.2:5432. They must never reach the Docker host itself, sibling Docker
# networks, link-local metadata, or RFC1918 infrastructure. These rules are
# intentionally host-level because the worker container is not granted NET_ADMIN.
set -euo pipefail

SUBNET="${ARTEX_WORKER_SUBNET:-172.19.0.0/16}"
DB_IP="${ARTEX_DB_IP:-172.19.0.2}"

add_once() {
  iptables -C "$@" 2>/dev/null || iptables -A "$@"
}

add_once DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
add_once DOCKER-USER -s "$SUBNET" -d "$DB_IP/32" -p tcp --dport 5432 -j ACCEPT
for net in 169.254.0.0/16 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8; do
  add_once DOCKER-USER -s "$SUBNET" -d "$net" -j REJECT
done

# Container-to-host traffic is INPUT, not FORWARD. The deploy bridge has no
# business reaching any host service (SSH/UI/DB or co-tenant published ports).
iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
  || iptables -I INPUT 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
add_once INPUT -s "$SUBNET" -j REJECT

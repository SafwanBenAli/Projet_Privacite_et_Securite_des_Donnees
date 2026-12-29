#!/bin/bash
# Vérifie l'étape 1 : conteneurs lancés, POX joignable, switch piloté par POX.
cd "$(dirname "$0")/.." || exit 1
echecs=0

verifier() {
    local titre="$1"; shift
    if "$@" >/tmp/etape1.log 2>&1; then
        echo "[OK]    $titre"
    else
        echo "[ECHEC] $titre"; sed 's/^/        /' /tmp/etape1.log; echecs=$((echecs + 1))
    fi
}

verifier "Open vSwitch répond"           docker compose exec -T mininet ovs-vsctl show
verifier "POX joignable depuis mininet"  docker compose exec -T mininet bash -c 'timeout 3 bash -c "</dev/tcp/$POX_IP/$POX_PORT"'
verifier "Ping h1 <-> h2 à travers POX"  docker compose exec -T mininet python3 /app/test_etape1.py

if [ "$echecs" -eq 0 ]; then echo "Étape 1 validée"; else echo "$echecs test(s) en échec"; exit 1; fi

#!/bin/bash
# Mesure chaque attaque sans puis avec le détecteur.
# POX est recréé avant chaque mesure pour repartir d'un contrôleur vierge.
set -e
cd "$(dirname "$0")"

mesurer() {
    POX_APP="$1" docker compose up -d --wait --force-recreate pox >/dev/null 2>&1
    docker compose exec -T mininet python3 /app/mesures.py "$2"
}

echo "===== SANS protection (commutateur simple) ====="
mesurer forwarding.l2_learning arp
mesurer forwarding.l2_learning dos
echo
echo "===== AVEC protection (détecteur POX) ====="
mesurer detecteur arp
mesurer detecteur dos

#!/bin/bash
# Trafic légitime, pour le contraste avec les attaques.
# Les clients consultent le serveur web à un rythme normal.
#
# Usage (depuis la console Mininet) :
#     client1 bash /app/attaques/trafic_normal.sh 20
set -e

CIBLE="10.0.1.10"
DUREE="${1:-20}"
fin=$(( $(date +%s) + DUREE ))

echo "Requêtes HTTP normales vers ${CIBLE} pendant ${DUREE} s"
n=0
while [ "$(date +%s)" -lt "$fin" ]; do
    curl -s -o /dev/null -m 3 "http://${CIBLE}/" && n=$((n + 1))
    sleep 1
done
echo "${n} requêtes envoyées."

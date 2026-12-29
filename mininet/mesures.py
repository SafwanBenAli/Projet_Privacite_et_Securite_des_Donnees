#!/usr/bin/env python3
"""Mesures avant/après pour la démo et le rapport.

À lancer avec un contrôleur déjà en route. L'argument donne l'étiquette
affichée (« SANS protection » ou « AVEC protection »). On mesure, pour de
vrai, l'effet des deux attaques et l'effet du contrôleur :

  - ARP spoofing : la MAC que le client associe à la passerelle (usurpée ?)
  - DoS : le nombre de paquets SYN qui atteignent réellement le serveur web,
    et si une règle de blocage a été posée.
"""
import sys
import time

sys.path.insert(0, "/app")
from mininet.log import setLogLevel
from topologie import arreter, demarrer

WEB = "10.0.1.10"
MAC_ATTAQUANT = "00:00:00:00:02:66"
MAC_PASSERELLE = "00:00:00:00:02:01"
PLAFOND = 300000   # borne le comptage pour ne pas saturer la capture


def mac_passerelle(hote):
    hote.cmd("ping -c1 -W1 10.0.2.1 >/dev/null 2>&1")
    import re
    t = re.search(r"lladdr ([0-9a-f:]{17})", hote.cmd("ip neigh show 10.0.2.1"))
    return t.group(1) if t else "aucune"


def drop_pose(net):
    return "02:66" in net["s2"].cmd("ovs-ofctl dump-flows s2") \
        and "drop" in net["s2"].cmd("ovs-ofctl dump-flows s2")


def main():
    etiquette = sys.argv[1] if len(sys.argv) > 1 else "mesure"
    setLogLevel("error")
    net = demarrer()
    try:
        # apprentissage du réseau (trafic normal préalable)
        for n in ("client1", "client2", "gen1"):
            net[n].cmd("ping -c1 -W1 10.0.2.1 >/dev/null 2>&1")
        net["client1"].cmd(f"curl -s -o /dev/null -m2 http://{WEB}/")
        time.sleep(1)

        print(f"\n===== {etiquette} =====")

        # --- ARP spoofing ---
        net["attaquant"].cmd("python3 /app/attaques/arp_spoof.py "
                             "--duree 6 --intervalle 0.5 >/dev/null 2>&1 &")
        time.sleep(4)
        vue = mac_passerelle(net["client1"])
        poison = "OUI (trafic détourné)" if vue == MAC_ATTAQUANT else "non"
        print(f"ARP spoofing : client1 voit la passerelle comme {vue}")
        print(f"               cache empoisonné : {poison}")
        print(f"               règle de blocage posée : {'oui' if drop_pose(net) else 'non'}")
        net["attaquant"].cmd("pkill -f arp_spoof 2>/dev/null")
        time.sleep(2)

        # --- DoS : SYN atteignant réellement le serveur ---
        net["web"].cmd(f"rm -f /tmp/syn.pcap; timeout 12 tcpdump -i web-eth0 -nn "
                       f"-c {PLAFOND} 'tcp[tcpflags]&tcp-syn!=0 and dst port 80' "
                       f"-w /tmp/syn.pcap >/dev/null 2>&1 &")
        time.sleep(1)
        net["attaquant"].cmd("bash /app/attaques/dos.sh 8 >/dev/null 2>&1 &")
        time.sleep(10)
        syn = net["web"].cmd("tcpdump -r /tmp/syn.pcap 2>/dev/null | wc -l").strip()
        syn = int(syn) if syn.isdigit() else 0
        borne = f"{syn}" + ("+ (plafond atteint)" if syn >= PLAFOND else "")
        print(f"DoS : paquets SYN ayant atteint le serveur web : {borne}")
        print(f"      règle de blocage posée : {'oui' if drop_pose(net) else 'non'}")
        net["attaquant"].cmd("pkill -f dos.sh 2>/dev/null")
    finally:
        arreter(net)
    return 0


if __name__ == "__main__":
    sys.exit(main())

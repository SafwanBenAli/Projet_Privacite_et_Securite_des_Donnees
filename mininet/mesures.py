#!/usr/bin/env python3
"""Mesures avant/après pour la démonstration.

Usage : mesures.py [arp|dos]
Chaque attaque est mesurée dans une session séparée, avec un contrôleur
redémarré : un attaquant déjà bloqué pour l'une fausserait la mesure de l'autre.
"""
import re
import sys
import time

from mininet.log import setLogLevel

from topologie import MACHINES, arreter, demarrer

WEB = MACHINES["web"][1]
MAC_ATTAQUANT = MACHINES["attaquant"][2]
DUREE_DOS = 12


def machines_bloquees(net):
    """Noms des machines visées par une règle OpenFlow drop."""
    regles = [ligne for sw in ("s1", "s2")
              for ligne in net[sw].cmd(f"ovs-ofctl dump-flows {sw}").splitlines()
              if "actions=drop" in ligne]
    noms = [nom for nom, (_, _, mac) in MACHINES.items()
            if any(f"dl_src={mac}" in ligne for ligne in regles)]
    return ", ".join(noms) or "aucune"


def mesurer_arp(net):
    net["attaquant"].cmd("python3 /app/attaques/arp_spoof.py "
                         "--duree 8 --intervalle 0.5 >/dev/null 2>&1 &")
    time.sleep(4)
    net["client1"].cmd("ping -c1 -W1 10.0.2.1")
    trouve = re.search(r"lladdr ([0-9a-f:]{17})",
                       net["client1"].cmd("ip neigh show 10.0.2.1"))
    mac = trouve.group(1) if trouve else "aucune"
    print(f"ARP spoofing : passerelle vue par client1 : {mac}")
    print(f"               cache empoisonné           : {'oui' if mac == MAC_ATTAQUANT else 'non'}")
    print(f"               machines bloquées          : {machines_bloquees(net)}")


def mesurer_dos(net):
    # Sans cette suppression, Ubuntu refuse d'écraser la capture précédente
    # (fs.protected_regular) et on relirait l'ancienne mesure.
    net["web"].cmd("rm -f /tmp/syn.pcap")
    net["web"].cmd("tcpdump -i web-eth0 -nn -s 64 -w /tmp/syn.pcap "
                   "'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and dst port 80 "
                   "and not src net 10.0.0.0/16' >/dev/null 2>&1 &")
    time.sleep(1)
    net["attaquant"].cmd(f"bash /app/attaques/dos.sh {DUREE_DOS} >/dev/null 2>&1 &")
    time.sleep(3)
    servies = 0
    for _ in range(8):
        code = net["client1"].cmd("curl -s -o /dev/null -m 0.8 -w '%{http_code}' "
                                  f"http://{WEB}/").strip()
        servies += code == "200"
        time.sleep(0.2)
    bloquees = machines_bloquees(net)
    time.sleep(DUREE_DOS)
    net["web"].cmd("pkill tcpdump; sleep 1")
    if net["web"].cmd("test -s /tmp/syn.pcap && echo ok").strip() != "ok":
        raise RuntimeError("la capture tcpdump a échoué, mesure impossible")
    syn = net["web"].cmd("tcpdump -nr /tmp/syn.pcap 2>/dev/null | wc -l").strip()
    print(f"DoS : SYN usurpés reçus par le serveur : {syn}")
    print(f"      requêtes de client1 servies      : {servies}/8 pendant l'attaque")
    print(f"      machines bloquées                : {bloquees}")


def main():
    scenario = sys.argv[1] if len(sys.argv) > 1 else "arp"
    setLogLevel("error")
    net = demarrer()
    try:
        # Trafic normal : le contrôleur apprend le réseau
        for nom in ("client1", "client2"):
            net[nom].cmd("ping -c1 -W1 10.0.2.1")
            net[nom].cmd(f"curl -s -o /dev/null -m 2 http://{WEB}/")
        (mesurer_dos if scenario == "dos" else mesurer_arp)(net)
    finally:
        arreter(net)


if __name__ == "__main__":
    main()

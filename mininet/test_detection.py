#!/usr/bin/env python3
"""Test de la détection : le détecteur POX repère et bloque chaque attaque.

Usage : test_detection.py [arp|dos]
Le Makefile redemarre POX avant chaque sous-test pour repartir d'un état propre.
Le détecteur doit déjà tourner (POX_APP=detecteur).
"""
import re
import sys
import time

from mininet.log import setLogLevel

from topologie import MACHINES, arreter, demarrer

MAC_ATTAQUANT = "00:00:00:00:02:66"
MAC_PASSERELLE = "00:00:00:00:02:01"
WEB = "10.0.1.10"
echecs = 0


def verifier(titre, ok, detail=""):
    global echecs
    print(f"{'[OK]   ' if ok else '[ECHEC]'} {titre}{' : ' + detail if detail else ''}")
    echecs += not ok


def apprendre_le_reseau(net):
    """Trafic normal : le détecteur apprend les vraies associations IP -> MAC."""
    for nom in ("client1", "client2", "gen1", "gen2"):
        net[nom].cmd("ping -c1 -W1 10.0.2.1 >/dev/null 2>&1")
        net[nom].cmd("ping -c1 -W1 10.0.1.1 >/dev/null 2>&1")
    net["client1"].cmd(f"curl -s -o /dev/null -m 3 http://{WEB}/")
    time.sleep(1)


def regle_drop_presente(net, mac):
    """Vrai si un switch a une règle OpenFlow qui jette la MAC donnée."""
    for sw in ("s1", "s2"):
        flux = net[sw].cmd(f"ovs-ofctl dump-flows {sw}")
        for ligne in flux.splitlines():
            if mac in ligne.lower() and "actions=drop" in ligne.replace(" ", ""):
                return True
    return False


def test_arp(net):
    client1 = net["client1"]
    avant = mac_vue(client1)
    verifier("Avant : client1 voit la vraie passerelle", avant == MAC_PASSERELLE, avant)

    net["attaquant"].cmd("python3 /app/attaques/arp_spoof.py "
                         "--duree 12 --intervalle 1 >/tmp/arp.log 2>&1 &")
    time.sleep(4)  # le temps que le détecteur voie l'usurpation et bloque

    verifier("Règle drop posée sur l'attaquant", regle_drop_presente(net, MAC_ATTAQUANT))

    # L'attaquant étant bloqué, client1 réapprend la vraie passerelle
    client1.cmd("ip neigh flush all")
    recup = mac_vue(client1)
    verifier("Après : cache ARP de client1 revenu au bon état",
             recup == MAC_PASSERELLE, recup)
    net["attaquant"].cmd("kill %python3 2>/dev/null")


def test_dos(net):
    code = net["client1"].cmd(f"curl -s -o /dev/null -m 3 -w '%{{http_code}}' "
                              f"http://{WEB}/").strip()
    verifier("Avant : le serveur web répond", code == "200", f"HTTP {code}")

    net["attaquant"].cmd("bash /app/attaques/dos.sh 12 >/tmp/dos.log 2>&1 &")
    time.sleep(5)  # détection + blocage

    verifier("Règle drop posée sur l'attaquant", regle_drop_presente(net, MAC_ATTAQUANT))

    # Le flood dure encore : les clients doivent garder l'accès au serveur
    servies = 0
    for _ in range(8):
        code = net["client1"].cmd(f"curl -s -o /dev/null -m 2 -w '%{{http_code}}' "
                                  f"http://{WEB}/").strip()
        servies += code == "200"
        time.sleep(0.3)
    verifier("Pendant l'attaque : le serveur web répond", servies >= 7,
             f"{servies}/8 requêtes servies")
    victimes = [n for n, (_, _, mac) in MACHINES.items()
                if mac != MAC_ATTAQUANT and regle_drop_presente(net, mac)]
    verifier("Aucune machine légitime bloquée", not victimes, ", ".join(victimes))
    net["attaquant"].cmd("pkill -f dos.sh 2>/dev/null; kill %bash 2>/dev/null")


def mac_vue(hote, ip="10.0.2.1"):
    hote.cmd(f"ping -c1 -W1 {ip} >/dev/null 2>&1")
    trouve = re.search(r"lladdr ([0-9a-f:]{17})", hote.cmd(f"ip neigh show {ip}"))
    return trouve.group(1) if trouve else "aucune"


def main():
    scenario = sys.argv[1] if len(sys.argv) > 1 else "arp"
    setLogLevel("error")
    net = demarrer()
    try:
        apprendre_le_reseau(net)
        if scenario == "dos":
            test_dos(net)
        else:
            test_arp(net)
    finally:
        arreter(net)

    etiquette = "DoS" if scenario == "dos" else "ARP spoofing"
    print(f"Détection {etiquette} validée" if not echecs
          else f"{echecs} test(s) en échec")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())

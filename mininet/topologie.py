#!/usr/bin/env python3
"""Topologie du sujet : deux sous-réseaux séparés par un routeur.

    sous-réseau 1 (10.0.1.0/24)          sous-réseau 2 (10.0.2.0/24)
    web, gen1, gen2 --- s1 --- r1 --- s2 --- client1, client2, attaquant

s1 et s2 sont des switchs OpenFlow pilotés par POX (conteneur distant).
r1 est une machine Linux qui route les paquets entre les deux sous-réseaux.
"""
import logging
import os

from mininet.clean import cleanup
from mininet.cli import CLI
from mininet.log import lg, setLogLevel
from mininet.net import Mininet
from mininet.node import Node, OVSSwitch, RemoteController

POX_IP = os.environ.get("POX_IP", "172.30.0.10")
POX_PORT = int(os.environ.get("POX_PORT", "6633"))
# Sans module noyau, Open vSwitch fonctionne en espace utilisateur
DATAPATH = "kernel" if os.path.isdir("/sys/module/openvswitch") else "user"

# nom : (switch, adresse IP, adresse MAC). L'ordre fixe le numéro de port.
MACHINES = {
    "web":       ("s1", "10.0.1.10", "00:00:00:00:01:10"),
    "gen1":      ("s1", "10.0.1.11", "00:00:00:00:01:11"),
    "gen2":      ("s1", "10.0.1.12", "00:00:00:00:01:12"),
    "client1":   ("s2", "10.0.2.11", "00:00:00:00:02:11"),
    "client2":   ("s2", "10.0.2.12", "00:00:00:00:02:12"),
    "attaquant": ("s2", "10.0.2.66", "00:00:00:00:02:66"),
}
# switch : (adresse IP de r1, adresse MAC de r1) sur ce sous-réseau
PASSERELLES = {
    "s1": ("10.0.1.1", "00:00:00:00:01:01"),
    "s2": ("10.0.2.1", "00:00:00:00:02:01"),
}


class Routeur(Node):
    """Machine Linux avec le routage IP activé."""

    def config(self, **params):
        resultat = super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")
        # rp_filter désactivé : sinon le routeur jette les paquets dont la
        # source est usurpée (ex. le DoS --rand-source). On veut au contraire
        # qu'ils atteignent la cible pour le scénario d'attaque.
        self.cmd("sysctl -w net.ipv4.conf.all.rp_filter=0")
        self.cmd("sysctl -w net.ipv4.conf.default.rp_filter=0")
        for intf in self.intfNames():
            self.cmd(f"sysctl -w net.ipv4.conf.{intf}.rp_filter=0")
        return resultat


def creer_reseau():
    """Construit le réseau sans le démarrer."""
    net = Mininet(controller=None)
    net.addController("c0", controller=RemoteController, ip=POX_IP, port=POX_PORT)

    # failMode secure : un switch sans contrôleur ne transmet rien
    for nom in PASSERELLES:
        net.addSwitch(nom, cls=OVSSwitch, protocols="OpenFlow10",
                      failMode="secure", datapath=DATAPATH)

    r1 = net.addHost("r1", cls=Routeur, ip=None)
    for i, (switch, (ip, mac)) in enumerate(PASSERELLES.items()):
        net.addLink(r1, net[switch], intfName1=f"r1-eth{i}",
                    addr1=mac, params1={"ip": f"{ip}/24"})

    for nom, (switch, ip, mac) in MACHINES.items():
        hote = net.addHost(nom, ip=f"{ip}/24", mac=mac,
                           defaultRoute=f"via {PASSERELLES[switch][0]}")
        net.addLink(hote, net[switch])
    return net


def demarrer():
    """Démarre le réseau et le serveur web, puis renvoie le réseau."""
    niveau = lg.getEffectiveLevel()
    lg.setLevel(logging.ERROR)
    cleanup()  # efface les restes d'une exécution interrompue, sans affichage
    lg.setLevel(niveau)
    net = creer_reseau()
    net.start()
    # Les cartes virtuelles délèguent le calcul des sommes de contrôle et
    # regroupent les paquets : on désactive pour voir de vrais paquets.
    for hote in net.hosts:
        for intf in hote.intfNames():
            hote.cmd(f"ethtool -K {intf} tx off tso off gso off gro off")
        # SYN cookies : le serveur encaisse un SYN flood sans saturer sa file
        hote.cmd("sysctl -w net.ipv4.tcp_syncookies=1 >/dev/null 2>&1")
        hote.cmd("sysctl -w net.core.somaxconn=1024 >/dev/null 2>&1")
    if not net.waitConnected(timeout=15):
        net.stop()
        raise RuntimeError(f"Les switchs ne joignent pas POX ({POX_IP}:{POX_PORT})")
    net["web"].cmd("python3 /app/www/serveur.py >/tmp/web.log 2>&1 &")
    # Attend que le serveur web réponde avant de rendre la main
    net["web"].cmd("curl -s -o /dev/null --retry 20 --retry-delay 1 "
                   "--retry-connrefused http://127.0.0.1/")
    return net


def arreter(net):
    """Arrête le serveur web et le réseau."""
    net["web"].cmd("kill %python3 2>/dev/null")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    reseau = demarrer()
    try:
        CLI(reseau)
    finally:
        arreter(reseau)

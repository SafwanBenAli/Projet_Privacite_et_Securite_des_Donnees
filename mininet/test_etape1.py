#!/usr/bin/env python3
"""Test de l'étape 1 : un switch, deux hôtes, et POX comme contrôleur distant."""
import os
import sys

from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

IP = os.environ.get("POX_IP", "172.30.0.10")
PORT = int(os.environ.get("POX_PORT", "6633"))
# Sans module noyau, Open vSwitch fonctionne en espace utilisateur
DATAPATH = "kernel" if os.path.isdir("/sys/module/openvswitch") else "user"


def main():
    setLogLevel("info")
    net = Mininet(controller=None, autoSetMacs=True)
    net.addController("c0", controller=RemoteController, ip=IP, port=PORT)
    # failMode secure : sans contrôleur, le switch ne transmet rien.
    # Si le ping passe, c'est donc bien POX qui a installé les règles.
    s1 = net.addSwitch("s1", cls=OVSSwitch, protocols="OpenFlow10",
                       failMode="secure", datapath=DATAPATH)
    for nom in ("h1", "h2"):
        net.addLink(net.addHost(nom), s1)
    try:
        net.start()
        connecte = net.waitConnected(timeout=15)
        perte = net.pingAll() if connecte else 100
    finally:
        net.stop()

    print(f"Switch connecté à POX : {'oui' if connecte else 'non'}")
    print(f"Paquets perdus : {perte:.0f} %")
    return 0 if connecte and perte == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

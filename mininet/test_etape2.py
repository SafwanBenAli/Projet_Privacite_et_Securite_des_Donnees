#!/usr/bin/env python3
"""Test de l'étape 2 : la topologie du sujet fonctionne sans attaque."""
import re
import sys
import time

from mininet.log import setLogLevel

from topologie import MACHINES, arreter, demarrer

WEB = MACHINES["web"][1]
echecs = 0


def verifier(titre, ok, detail=""):
    global echecs
    print(f"{'[OK]   ' if ok else '[ECHEC]'} {titre}{' : ' + detail if detail else ''}")
    echecs += not ok


def main():
    setLogLevel("error")
    net = demarrer()
    try:
        verifier("s1 et s2 connectés à POX", all(s.connected() for s in net.switches))

        machines = [net[nom] for nom in MACHINES]
        perte = net.ping(machines)
        verifier("Ping entre les 6 machines", perte == 0, f"{perte:.0f} % de perte")

        # Un paquet part avec un TTL de 64 : 63 à l'arrivée = un routeur traversé
        ttl = re.search(r"ttl=(\d+)", net["client1"].cmd(f"ping -c1 -W2 {WEB}"))
        ttl = ttl.group(1) if ttl else "aucun"
        verifier("client1 vers web passe par r1", ttl == "63", f"TTL {ttl}")

        time.sleep(1)
        for nom in ("client1", "client2"):
            code = net[nom].cmd("curl -s -o /dev/null -m 5 "
                                f"-w '%{{http_code}}' http://{WEB}/").strip()
            verifier(f"Page web depuis {nom}", code == "200", f"HTTP {code}")

        net["web"].cmd("iperf -s >/tmp/iperf.log 2>&1 &")
        time.sleep(1)
        for nom in ("gen1", "gen2"):
            sortie = net[nom].cmd(f"timeout 15 iperf -c {WEB} -t 3")
            debit = re.search(r"([\d.]+ [KMG]?bits/sec)", sortie)
            verifier(f"Flux TCP de {nom} vers web", bool(debit),
                     debit.group(1) if debit else sortie.strip())
        net["web"].cmd("kill %iperf")
    finally:
        arreter(net)

    print("Étape 2 validée" if not echecs else f"{echecs} test(s) en échec")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())

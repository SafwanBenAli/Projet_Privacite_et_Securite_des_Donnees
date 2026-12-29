#!/usr/bin/env python3
"""Collecte d'un jeu de données réel pour l'apprentissage.

On fait tourner trois scénarios dans le réseau simulé (trafic normal,
ARP spoofing, DoS) et on capture le trafic réellement émis par chaque
machine avec tcpdump. On découpe ensuite la capture en fenêtres de temps
et, pour chaque machine et chaque fenêtre, on calcule des caractéristiques
observables par un contrôleur SDN. Chaque ligne est étiquetée par le
scénario qui tournait : ce sont de vraies mesures, rien n'est inventé.

Caractéristiques par (machine, fenêtre) :
    paquets        nombre de paquets émis
    taille_moy     taille moyenne des paquets (octets)
    ratio_arp      part de paquets ARP
    ratio_syn      part de segments TCP SYN
    ip_dst_distinctes   nombre d'adresses IP destination différentes
    ip_src_distinctes   nombre d'adresses IP source différentes (le DoS
                        usurpe des sources au hasard -> beaucoup)

Étiquettes : normal = 0, arp_spoof = 1, dos = 2.
"""
import os
import sys
import time

sys.path.insert(0, "/app")  # pour trouver topologie.py

from mininet.log import setLogLevel
from scapy.all import ARP, IP, TCP, rdpcap

from topologie import MACHINES, arreter, demarrer

FENETRE = 0.5          # largeur d'une fenêtre de temps (secondes)
DUREE = 16             # durée de chaque scénario (secondes)
DOSSIER = "/tmp/captures"
SORTIE = "/app/ml/donnees.csv"
WEB = "10.0.1.10"
ETIQUETTES = {"normal": 0, "arp_spoof": 1, "dos": 2}
COLONNES = ["paquets", "taille_moy", "ratio_arp", "ratio_syn",
            "ip_dst_distinctes", "ip_src_distinctes", "etiquette"]


def capturer(hote, fichier, duree):
    """Lance une capture du trafic ÉMIS par l'hôte (filtre sur sa MAC)."""
    mac = hote.MAC()
    intf = hote.defaultIntf().name
    hote.cmd(f"timeout {duree + 1} tcpdump -i {intf} -s 96 -w {fichier} "
             f"'ether src {mac}' >/dev/null 2>&1 &")


def scenario_normal(net, duree):
    """Trafic légitime varié : HTTP, pings, flux TCP."""
    fin = time.time() + duree
    net["gen1"].cmd(f"timeout {duree} iperf -c {WEB} -t {duree} >/dev/null 2>&1 &")
    net["gen2"].cmd(f"timeout {duree} iperf -c {WEB} -t {duree} >/dev/null 2>&1 &")
    while time.time() < fin:
        for nom in ("client1", "client2"):
            net[nom].cmd(f"curl -s -o /dev/null -m 2 http://{WEB}/ &")
            net[nom].cmd("ping -c1 -W1 10.0.2.1 >/dev/null 2>&1 &")
        net["attaquant"].cmd(f"curl -s -o /dev/null -m 2 http://{WEB}/ &")
        time.sleep(1)


def scenario_arp(net, duree):
    net["attaquant"].cmd(f"timeout {duree} python3 /app/attaques/arp_spoof.py "
                         f"--duree {duree} --intervalle 0.5 >/dev/null 2>&1")


def scenario_dos(net, duree):
    """DoS à cadence maîtrisée (pour mesurer sans saturer la capture)."""
    # -i u800 ~ 1250 paquets/s : largement au-dessus du normal, mais mesurable
    net["attaquant"].cmd(f"timeout {duree} hping3 -S --rand-source -i u800 "
                         f"-p 80 {WEB} >/dev/null 2>&1")


def extraire(fichier, mac, etiquette, lignes):
    """Découpe une capture en fenêtres et calcule les caractéristiques."""
    if not os.path.exists(fichier):
        return
    try:
        paquets = rdpcap(fichier)
    except Exception:
        return
    fenetres = {}
    for p in paquets:
        t = float(p.time)
        cle = int(t / FENETRE)
        f = fenetres.setdefault(cle, {"n": 0, "octets": 0, "arp": 0, "syn": 0,
                                      "dst": set(), "src": set()})
        f["n"] += 1
        f["octets"] += len(p)
        if p.haslayer(ARP):
            f["arp"] += 1
        if p.haslayer(IP):
            ip = p[IP]
            f["dst"].add(ip.dst)
            f["src"].add(ip.src)
            if p.haslayer(TCP) and (int(p[TCP].flags) & 0x02):
                f["syn"] += 1
    for f in fenetres.values():
        if f["n"] == 0:
            continue
        lignes.append([
            f["n"],
            round(f["octets"] / f["n"], 1),
            round(f["arp"] / f["n"], 3),
            round(f["syn"] / f["n"], 3),
            len(f["dst"]),
            len(f["src"]),
            etiquette,
        ])


def main():
    setLogLevel("error")
    os.makedirs(DOSSIER, exist_ok=True)
    os.system(f"rm -f {DOSSIER}/*.pcap")
    net = demarrer()
    lignes = []
    try:
        # pour chaque scénario : (nom, machines à capturer, fonction de trafic)
        scenarios = [
            ("normal", ["client1", "client2", "gen1", "gen2", "attaquant"],
             scenario_normal),
            ("arp_spoof", ["attaquant"], scenario_arp),
            ("dos", ["attaquant"], scenario_dos),
        ]
        for nom, machines, trafic in scenarios:
            print(f"Scénario {nom} ({DUREE} s)...")
            fichiers = {}
            for m in machines:
                f = f"{DOSSIER}/{nom}_{m}.pcap"
                fichiers[m] = (f, net[m].MAC())
                capturer(net[m], f, DUREE)
            time.sleep(1)
            trafic(net, DUREE)
            time.sleep(2)  # laisse tcpdump vider ses tampons
            for m, (f, mac) in fichiers.items():
                extraire(f, mac, ETIQUETTES[nom], lignes)
    finally:
        arreter(net)

    with open(SORTIE, "w") as sortie:
        sortie.write(",".join(COLONNES) + "\n")
        for ligne in lignes:
            sortie.write(",".join(str(x) for x in ligne) + "\n")

    # petit bilan
    comptes = {0: 0, 1: 0, 2: 0}
    for ligne in lignes:
        comptes[ligne[-1]] += 1
    print(f"{len(lignes)} lignes écrites dans {SORTIE}")
    print(f"  normal={comptes[0]}  arp_spoof={comptes[1]}  dos={comptes[2]}")
    return 0 if all(comptes.values()) else 1


if __name__ == "__main__":
    sys.exit(main())

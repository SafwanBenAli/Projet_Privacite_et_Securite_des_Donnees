"""Arbre de décision entraîné, exporté en Python pur (sans sklearn).

Généré par ml/entrainement.py à partir de données réelles.
classer(v) prend un dictionnaire de caractéristiques et renvoie
0 (normal), 1 (arp_spoof) ou 2 (dos).
"""


def classer(v):
    if v['taille_moy'] <= 56.0:
        if v['ip_src_distinctes'] <= 125.0:
            if v['paquets'] <= 2.5:
                return 0  # normal
            else:
                return 1  # arp_spoof
        else:
            return 2  # dos
    else:
        return 0  # normal

ORDRE = ['paquets', 'taille_moy', 'ratio_arp', 'ratio_syn', 'ip_dst_distinctes', 'ip_src_distinctes']

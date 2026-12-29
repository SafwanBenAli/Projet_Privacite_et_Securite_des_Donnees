"""Détecteur SDN : repère et bloque l'ARP spoofing et le DoS au niveau POX.

Socle heuristique, sans apprentissage automatique (ajouté à l'étape suivante) :

  - ARP spoofing : on retient la première association IP -> MAC vue sur le
    réseau (celle des vraies machines). Si une réponse ARP annonce ensuite
    cette IP avec une autre MAC, c'est une usurpation.

  - DoS : on compte, par MAC source, les paquets envoyés vers une passerelle
    (trafic « montant » qui traverse le routeur, comme le flood vers le
    serveur web). Un flot d'attaque en crée des milliers par seconde, bien
    au-dessus du trafic normal. Au-delà d'un seuil, c'est un DoS.

Pourquoi « vers une passerelle » : le flood traverse le routeur r1, qui le
réémet avec SA propre MAC. Si on comptait tout, on finirait par accuser le
routeur. En ne comptant que le trafic qui MONTE vers une passerelle, on
attribue toujours le flood à sa vraie source, jamais au routeur qui le relaie.

Dans les deux cas, on bloque la MAC fautive avec une règle OpenFlow « drop » :
tout le filtrage passe par le contrôleur, comme le demande le sujet. Le reste
du temps, le module se comporte comme un switch apprenant (L2).
"""
import time
from collections import defaultdict, deque

from pox.core import core
import pox.openflow.libopenflow_01 as of

log = core.getLogger()

# --- Réglages de détection ---
FENETRE = 5.0        # secondes : largeur de la fenêtre glissante pour le DoS
SEUIL_DOS = 100      # paquets d'une même MAC vers une passerelle -> DoS
BLOCAGE = 60         # secondes : durée de vie d'une règle de blocage
PRIORITE_DROP = 60000
PRIORITE_FLUX = of.OFP_DEFAULT_PRIORITY


class Detecteur(object):
    def __init__(self):
        core.openflow.addListeners(self)
        self.ip_vers_mac = {}                   # IP -> MAC de confiance (ARP)
        self.ip_propre = {}                     # MAC -> sa propre IP (ARP)
        self.passerelles = set()                # MAC qui relaient vers un autre réseau
        self.flux_recents = defaultdict(deque)  # MAC -> dates des paquets montants
        self.bloquees = {}                      # MAC -> date de blocage
        self.table_ports = defaultdict(dict)    # dpid -> {MAC: port}

    # ------------------------------------------------------------------ #
    def _bloquer(self, event, mac, motif):
        """Installe une règle drop sur le switch pour la MAC donnée."""
        deja = mac in self.bloquees
        self.bloquees[mac] = time.time()
        regle = of.ofp_flow_mod()
        regle.match.dl_src = mac
        regle.priority = PRIORITE_DROP
        regle.hard_timeout = BLOCAGE
        event.connection.send(regle)            # aucune action = drop
        if not deja:
            log.warning("BLOCAGE de %s : %s", mac, motif)

    def _reinstaller_blocages(self, connection):
        """Repose les règles drop quand un switch (re)apparaît."""
        maintenant = time.time()
        for mac, debut in list(self.bloquees.items()):
            if maintenant - debut > BLOCAGE:
                del self.bloquees[mac]
                continue
            regle = of.ofp_flow_mod()
            regle.match.dl_src = mac
            regle.priority = PRIORITE_DROP
            regle.hard_timeout = BLOCAGE
            connection.send(regle)

    # ------------------------------------------------------------------ #
    def _apprendre_arp(self, paquet):
        """Apprend les associations IP -> MAC et repère une usurpation."""
        a = paquet.find('arp')
        if a is None:
            return None
        ip = str(a.protosrc)
        mac = str(a.hwsrc)
        if ip == "0.0.0.0":
            return None
        # la première IP annoncée par une MAC est considérée comme la sienne
        self.ip_propre.setdefault(mac, ip)
        connue = self.ip_vers_mac.get(ip)
        if connue is None:
            self.ip_vers_mac[ip] = mac
            return None
        if connue != mac:
            return ("ARP spoofing (%s annoncee comme %s au lieu de %s)"
                    % (ip, mac, connue))
        return None

    def _reperer_passerelle(self, paquet):
        """Marque comme passerelle une MAC destinataire qui relaie le paquet."""
        ip = paquet.find('ipv4')
        if ip is None:
            return
        dst = str(paquet.dst)
        propre = self.ip_propre.get(dst)
        # destinataire dont la propre IP n'est pas la destination finale : il relaie
        if propre is not None and str(ip.dstip) != propre:
            self.passerelles.add(dst)

    def _compter_dos(self, paquet):
        """Compte le trafic montant vers une passerelle ; renvoie un motif si DoS."""
        if paquet.find('ipv4') is None:
            return None
        if str(paquet.dst) not in self.passerelles:
            return None                          # seul le trafic vers une passerelle compte
        mac = str(paquet.src)
        if mac in self.passerelles:
            return None                          # jamais la passerelle elle-même
        maintenant = time.time()
        dates = self.flux_recents[mac]
        dates.append(maintenant)
        while dates and dates[0] < maintenant - FENETRE:
            dates.popleft()
        if len(dates) > SEUIL_DOS:
            return "DoS (%d paquets en %.0f s)" % (len(dates), FENETRE)
        return None

    # ------------------------------------------------------------------ #
    def _handle_ConnectionUp(self, event):
        log.info("Switch dpid %s connecte", event.dpid)
        self._reinstaller_blocages(event.connection)

    def _handle_PacketIn(self, event):
        try:
            paquet = event.parsed
        except Exception:
            return                               # paquet illisible (bug ICMP de POX) : ignoré
        if paquet is None or not paquet.parsed:
            return
        mac_src = str(paquet.src)
        if mac_src in self.bloquees:
            return                               # déjà bloqué : la règle agit

        motif = self._apprendre_arp(paquet)
        if motif:
            self._bloquer(event, paquet.src, motif)
            return

        self._reperer_passerelle(paquet)
        motif = self._compter_dos(paquet)
        if motif:
            self._bloquer(event, paquet.src, motif)
            return

        # --- comportement de switch apprenant (laisse passer le trafic) ---
        table = self.table_ports[event.dpid]
        table[paquet.src] = event.port
        if paquet.dst.is_multicast or paquet.dst not in table:
            self._diffuser(event)
        else:
            self._installer_flux(event, paquet, table[paquet.dst])

    def _diffuser(self, event):
        msg = of.ofp_packet_out(data=event.ofp)
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        event.connection.send(msg)

    def _installer_flux(self, event, paquet, port_sortie):
        msg = of.ofp_flow_mod()
        msg.match = of.ofp_match.from_packet(paquet, event.port)
        msg.idle_timeout = 10
        msg.hard_timeout = 30
        msg.priority = PRIORITE_FLUX
        msg.actions.append(of.ofp_action_output(port=port_sortie))
        msg.data = event.ofp
        event.connection.send(msg)


def launch():
    core.registerNew(Detecteur)
    log.info("Detecteur ARP spoofing / DoS demarre")

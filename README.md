# Détection et blocage d'attaques dans un réseau SDN

Projet du cours Privacité et Sécurité des Données (Master 2 CDSI, UPHF).

Un réseau est simulé avec Mininet et piloté par un contrôleur SDN POX, le
tout dans deux conteneurs Docker. Deux attaques sont produites puis détectées
et bloquées au niveau du contrôleur : l'empoisonnement des tables ARP (ARP
spoofing) et le déni de service (DoS). Un volet d'apprentissage automatique
compare un arbre de décision, un KNN et un SVM sur des données réelles.

## Prérequis

Docker, Docker Compose et make, sur une machine Linux. L'accès au réseau est
nécessaire la première fois, pour construire les images.

## Démarrage rapide

La démonstration avant/après, qui mesure l'effet des deux attaques sans puis
avec le contrôleur :

```bash
make demo
```

## Commandes disponibles

| Commande              | Rôle                                                       |
|-----------------------|------------------------------------------------------------|
| `make demo`           | Démonstration avant/après (mesures réelles des attaques)   |
| `make test_topologie` | Teste la topologie (connectivité, accès web, flux TCP)     |
| `make test_attaques`  | Teste les deux attaques, sans protection                   |
| `make test_detection` | Teste la détection et le blocage par POX                   |
| `make test_ml`        | Collecte, entraîne et compare les trois modèles            |
| `make avant`          | Lance POX en commutateur simple, sans protection           |
| `make apres`          | Lance POX avec le détecteur, protection active             |
| `make cli`            | Ouvre la console Mininet                                   |
| `make logs`           | Affiche les journaux du contrôleur POX                     |
| `make down`           | Arrête et supprime les conteneurs                          |

## Organisation du projet

```
docker-compose.yml        Les deux conteneurs et leur réseau de contrôle
Makefile                  Les commandes de lancement et de test
demo.sh                   Démonstration avant/après
pox/
  Dockerfile              Image du contrôleur POX
  ext/detecteur.py        Détecteur ARP spoofing et DoS, blocage OpenFlow
mininet/
  Dockerfile              Image Mininet avec Open vSwitch
  entrypoint.sh           Démarrage d'Open vSwitch
  topologie.py            Deux sous-réseaux, un routeur, six machines
  attaques/
    arp_spoof.py          Empoisonnement ARP (Scapy)
    dos.sh                Déni de service (hping3)
    trafic_normal.sh      Trafic légitime, pour le contraste
  www/serveur.py          Serveur web du réseau simulé
  ml/
    collecte.py           Collecte des caractéristiques réelles
    entrainement.py       Entraînement et comparaison des trois modèles
  test_topologie.py       Test de la topologie
  test_attaques.py        Test des deux attaques
  test_detection.py       Test de la détection et du blocage
  mesures.py              Mesures avant/après pour la démonstration
```

## Principe de la détection

Le contrôleur POX agit en temps réel. Pour l'ARP spoofing, il retient la
première association entre une adresse IP et une adresse MAC, puis bloque toute
annonce qui contredit cette association. Pour le déni de service, il compte les
demandes envoyées vers une passerelle par adresse source et bloque une source au
delà d'un seuil, sans compter les réponses du serveur ni le routeur qui relaie. Le
blocage se fait par une règle OpenFlow qui jette les paquets de la source
fautive.

Le volet d'apprentissage automatique est hors ligne. Il collecte de vraies
mesures (`make test_ml`), compare les trois modèles et exporte l'arbre de
décision retenu. Le choix a été fait de garder l'heuristique seule dans le
contrôleur, pour qu'il reste léger et que chaque blocage soit explicable.

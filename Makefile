.PHONY: up avant apres test1 test2 test3 test4 cli logs shell down

up:      ## Construit et lance les deux conteneurs
	docker compose up -d --build --wait

test1:   ## Vérifie l'étape 1
	bash scripts/verifier_etape1.sh

test2:   ## Vérifie l'étape 2 (topologie complète)
	docker compose exec -T mininet python3 /app/test_etape2.py

test3:   ## Vérifie l'étape 3 (les attaques, sans protection)
	docker compose exec -T mininet python3 /app/test_etape3.py

avant:   ## Lance POX en switch simple (sans protection)
	docker compose up -d --wait

apres:   ## Lance POX avec le détecteur (protection active)
	POX_APP=detecteur docker compose up -d --wait

test4:   ## Vérifie l'étape 4 (détection et blocage par POX)
	POX_APP=detecteur docker compose up -d --wait
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/test_etape4.py arp
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/test_etape4.py dos

cli:     ## Lance la topologie et ouvre la console Mininet
	docker compose exec mininet python3 /app/topologie.py

logs:    ## Affiche les journaux de POX
	docker compose logs -f pox

shell:   ## Ouvre un terminal dans le conteneur Mininet
	docker compose exec mininet bash

down:    ## Arrête et supprime les conteneurs
	docker compose down

.PHONY: up test1 test2 cli logs shell down

up:      ## Construit et lance les deux conteneurs
	docker compose up -d --build --wait

test1:   ## Vérifie l'étape 1
	bash scripts/verifier_etape1.sh

test2:   ## Vérifie l'étape 2 (topologie complète)
	docker compose exec -T mininet python3 /app/test_etape2.py

test3:   ## Vérifie l'étape 3 (les attaques, sans protection)
	docker compose exec -T mininet python3 /app/test_etape3.py

cli:     ## Lance la topologie et ouvre la console Mininet
	docker compose exec mininet python3 /app/topologie.py

logs:    ## Affiche les journaux de POX
	docker compose logs -f pox

shell:   ## Ouvre un terminal dans le conteneur Mininet
	docker compose exec mininet bash

down:    ## Arrête et supprime les conteneurs
	docker compose down

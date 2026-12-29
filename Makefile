.PHONY: up test1 logs shell down

up:      ## Construit et lance les deux conteneurs
	docker compose up -d --build --wait

test1:   ## Vérifie l'étape 1
	bash scripts/verifier_etape1.sh

logs:    ## Affiche les journaux de POX
	docker compose logs -f pox

shell:   ## Ouvre un terminal dans le conteneur Mininet
	docker compose exec mininet bash

down:    ## Arrête et supprime les conteneurs
	docker compose down

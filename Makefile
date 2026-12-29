.PHONY: up avant apres test1 test2 test3 test4 test5 donnees entrainer demo cli logs shell down

up:      ## Construit et lance les deux conteneurs
	docker compose up -d --build --wait

test1:   ## Vérifie l'étape 1
	bash scripts/verifier_etape1.sh

test2:   ## Vérifie l'étape 2 (topologie complète)
	docker compose exec -T mininet python3 /app/test_etape2.py

test3:   ## Vérifie l'étape 3 (les attaques, sans protection)
	docker compose exec -T mininet python3 /app/test_etape3.py

avant:   ## Lance POX en switch simple (sans protection)
	docker compose up -d --build --wait

apres:   ## Lance POX avec le détecteur (protection active)
	POX_APP=detecteur docker compose up -d --build --wait

test4:   ## Vérifie l'étape 4 (détection et blocage par POX)
	POX_APP=detecteur docker compose up -d --build --wait
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/test_etape4.py arp
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/test_etape4.py dos

donnees: ## Collecte un jeu de données réel (switch simple, sans blocage)
	docker compose up -d --build --wait
	docker compose exec -T mininet python3 /app/ml/collecte.py

entrainer: ## Entraîne, compare les 3 modèles et exporte l'arbre vers POX
	docker compose exec -T mininet python3 /app/ml/entrainement.py
	@echo "Arbre de décision exporté dans mininet/ml/modele_arbre.py"

test5:   ## Vérifie l'étape 5 (collecte + entraînement + export)
	docker compose up -d --build --wait
	docker compose exec -T mininet python3 /app/ml/collecte.py
	docker compose exec -T mininet python3 /app/ml/entrainement.py

demo:    ## Démonstration avant/après (mesures réelles des deux attaques)
	@echo "============  DEMONSTRATION : SANS puis AVEC le detecteur  ============"
	docker compose up -d --build --wait
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/mesures.py "SANS protection (switch simple)"
	POX_APP=detecteur docker compose up -d --wait
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/mesures.py "AVEC protection (detecteur POX)"
	@echo "======================================================================"

cli:     ## Lance la topologie et ouvre la console Mininet
	docker compose exec mininet python3 /app/topologie.py

logs:    ## Affiche les journaux de POX
	docker compose logs -f pox

shell:   ## Ouvre un terminal dans le conteneur Mininet
	docker compose exec mininet bash

down:    ## Arrête et supprime les conteneurs
	docker compose down

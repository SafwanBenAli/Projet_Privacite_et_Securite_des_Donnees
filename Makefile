.PHONY: up avant apres test_topologie test_attaques test_detection test_ml donnees entrainer demo cli logs shell down

up:              ## Construit et lance les deux conteneurs
	docker compose up -d --build --wait

test_topologie:  ## Teste la topologie (connectivité, accès web, flux TCP)
	docker compose up -d --build --wait
	docker compose exec -T mininet python3 /app/test_topologie.py

test_attaques:   ## Teste les deux attaques, sans protection
	docker compose up -d --build --wait
	docker compose exec -T mininet python3 /app/test_attaques.py

avant:           ## Lance POX en commutateur simple (sans protection)
	docker compose up -d --build --wait

apres:           ## Lance POX avec le détecteur (protection active)
	POX_APP=detecteur docker compose up -d --build --wait

test_detection:  ## Teste la détection et le blocage par POX
	POX_APP=detecteur docker compose up -d --build --wait
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/test_detection.py arp
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/test_detection.py dos

donnees:         ## Collecte un jeu de données réel (sans blocage)
	docker compose up -d --build --wait
	docker compose exec -T mininet python3 /app/ml/collecte.py

entrainer:       ## Entraîne et compare les trois modèles, exporte l'arbre
	docker compose exec -T mininet python3 /app/ml/entrainement.py
	@echo "Arbre de décision exporté dans mininet/ml/modele_arbre.py"

test_ml:         ## Collecte, entraîne et compare les trois modèles
	docker compose up -d --build --wait
	docker compose exec -T mininet python3 /app/ml/collecte.py
	docker compose exec -T mininet python3 /app/ml/entrainement.py

demo:            ## Démonstration avant/après (mesures réelles des deux attaques)
	@echo "============  DEMONSTRATION : SANS puis AVEC le detecteur  ============"
	docker compose up -d --build --wait
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/mesures.py "SANS protection (commutateur simple)"
	POX_APP=detecteur docker compose up -d --wait
	docker compose restart pox >/dev/null && sleep 2
	docker compose exec -T mininet python3 /app/mesures.py "AVEC protection (detecteur POX)"
	@echo "======================================================================"

cli:             ## Lance la topologie et ouvre la console Mininet
	docker compose exec mininet python3 /app/topologie.py

logs:            ## Affiche les journaux de POX
	docker compose logs -f pox

shell:           ## Ouvre un terminal dans le conteneur Mininet
	docker compose exec mininet bash

down:            ## Arrête et supprime les conteneurs
	docker compose down

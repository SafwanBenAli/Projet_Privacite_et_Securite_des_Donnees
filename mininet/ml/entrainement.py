#!/usr/bin/env python3
"""Entraînement et comparaison de trois classifieurs sur les données réelles.

On compare, comme le suggère le sujet, un arbre de décision, un KNN et un SVM.
Pour chacun : validation croisée, puis exactitude, précision et rappel sur un
jeu de test mis de côté, et matrice de confusion. L'arbre de décision, le plus
simple à embarquer, est ensuite exporté en code Python pur (sans dépendance à
scikit-learn) pour être chargé par le contrôleur POX.
"""
import sys

import numpy as np
import pandas as pd
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier, _tree
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

DONNEES = "/app/ml/donnees.csv"
MODELE = "/app/ml/modele_arbre.py"   # copié ensuite dans pox/ext par le Makefile
NOMS = {0: "normal", 1: "arp_spoof", 2: "dos"}


def charger():
    d = pd.read_csv(DONNEES)
    X = d.drop(columns="etiquette")
    y = d["etiquette"]
    return X, y, list(X.columns)


def comparer(X, y):
    modeles = {
        "Arbre de décision": DecisionTreeClassifier(max_depth=5, random_state=0),
        "KNN (k=5)": make_pipeline(StandardScaler(),
                                   KNeighborsClassifier(n_neighbors=5)),
        "SVM (RBF)": make_pipeline(StandardScaler(),
                                   SVC(kernel="rbf", gamma="scale")),
    }
    print("=== Validation croisée (5 plis), exactitude moyenne ===")
    vc = {}
    for nom, m in modeles.items():
        scores = cross_val_score(m, X, y, cv=5)
        vc[nom] = scores.mean()
        print(f"  {nom:22s} : {scores.mean():.3f} (+/- {scores.std():.3f})")
    return modeles, vc


def evaluer(modeles, X, y):
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.3,
                                              random_state=0, stratify=y)
    print("\n=== Évaluation sur le jeu de test (30 %) ===")
    for nom, m in modeles.items():
        m.fit(X_tr, y_tr)
        pred = m.predict(X_te)
        print(f"\n{nom} : exactitude {accuracy_score(y_te, pred):.3f}")
        print(classification_report(y_te, pred,
              labels=[0, 1, 2], target_names=[NOMS[i] for i in (0, 1, 2)],
              zero_division=0))
        print("  matrice de confusion (lignes=vrai, colonnes=prédit) :")
        print("   ", confusion_matrix(y_te, pred, labels=[0, 1, 2]).tolist())
    return X_tr, y_tr


def exporter_arbre(arbre, colonnes, chemin):
    """Écrit l'arbre de décision en code Python pur (fonction classer)."""
    t = arbre.tree_
    noms = [colonnes[i] if i != _tree.TREE_UNDEFINED else "?"
            for i in t.feature]
    lignes = [
        '"""Arbre de décision entraîné, exporté en Python pur (sans sklearn).',
        "",
        "Généré par ml/entrainement.py à partir de données réelles.",
        "classer(v) prend un dictionnaire de caractéristiques et renvoie",
        "0 (normal), 1 (arp_spoof) ou 2 (dos).",
        '"""',
        "",
        "",
        "def classer(v):",
    ]

    def recurse(noeud, profondeur):
        marge = "    " * profondeur
        if t.feature[noeud] != _tree.TREE_UNDEFINED:
            nom = noms[noeud]
            seuil = round(float(t.threshold[noeud]), 3)
            lignes.append(f"{marge}if v[{nom!r}] <= {seuil}:")
            recurse(t.children_left[noeud], profondeur + 1)
            lignes.append(f"{marge}else:")
            recurse(t.children_right[noeud], profondeur + 1)
        else:
            classe = int(np.argmax(t.value[noeud][0]))
            lignes.append(f"{marge}return {classe}  # {NOMS[classe]}")

    recurse(0, 1)
    lignes.append("")
    lignes.append("ORDRE = %r" % colonnes)
    with open(chemin, "w") as f:
        f.write("\n".join(lignes) + "\n")


def main():
    X, y, colonnes = charger()
    print(f"{len(X)} exemples, {len(colonnes)} caractéristiques : {colonnes}\n")
    modeles, vc = comparer(X, y)
    evaluer(modeles, X, y)

    # On ré-entraîne l'arbre sur toutes les données et on l'exporte
    arbre = DecisionTreeClassifier(max_depth=5, random_state=0).fit(X, y)
    import os
    os.makedirs(os.path.dirname(MODELE), exist_ok=True)
    exporter_arbre(arbre, colonnes, MODELE)
    print(f"\nArbre exporté dans {MODELE}")

    # Vérifie que l'arbre exporté donne les mêmes réponses que scikit-learn
    sys.path.insert(0, os.path.dirname(MODELE))
    import importlib, modele_arbre
    importlib.reload(modele_arbre)
    accord = sum(modele_arbre.classer(dict(zip(colonnes, ligne))) == int(vrai)
                 for ligne, vrai in zip(X.values, y)) / len(X)
    print(f"Accord arbre exporté vs scikit-learn : {accord:.3f}")
    ok = accord == 1.0 and vc["Arbre de décision"] >= 0.9
    print("Validation ML réussie" if ok else "Critère non atteint")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

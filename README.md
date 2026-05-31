# Monitoring Réseau Client-Serveur — Mini-Projet RT2

## Description

Ce mini-projet implémente un système de monitoring simple en architecture client-serveur. Un `serveur.py` central collecte des rapports périodiques envoyés par des agents (`client.py`) distribués. Le projet est pensé pour être léger, pédagogique et facile à déployer sur plusieurs machines ou en local pour des tests.

Un document de rendu est inclus : `miniprojet.doc` (rapport et consignes de l'exposé).

## Fonctionnalités

- Collecte et affichage centralisés des statistiques CPU/RAM par agent.
- Support optionnel de `psutil` pour mesures réelles (si installé).
- Génération de valeurs simulées si `psutil` absent.
- Limitation de débit (rate limiting) et règles de bannissement pour résilience.
- Validation de timestamps pour éviter les données obsolètes.

## Structure du projet

```
projet-monitoring/
├── serveur.py       # Serveur central TCP
├── client.py        # Agent de monitoring
├── miniprojet.doc   # Rapport du projet (inclus)
└── README.md        # Ce fichier
```

## Prérequis

- Python 3.8 ou supérieur
- Bibliothèque optionnelle : `psutil` (pour les vraies métriques CPU/RAM)

Installation (optionnelle) :

```bash
pip install psutil
```

Sans `psutil`, l'agent enverra des valeurs simulées aléatoires.

## Exécution

Lancer le serveur :

```bash
python serveur.py
```

Le serveur par défaut écoute sur le port `5555` et affiche le résumé des statistiques toutes les `10` secondes.

Lancer un agent :

```bash
python client.py
```

L'agent demande une configuration minimale au démarrage :

- Identifiant agent (ex. `agent1`)
- Nom machine (hostname affiché)
- IP du serveur (par défaut `127.0.0.1`)
- Port (par défaut `5555`)
- Intervalle T (en secondes, par défaut `10`)

Pour arrêter proprement un agent : `Ctrl+C` (envoie automatiquement `BYE`).

## Protocole (résumé)

```
Client → Serveur :   HELLO <agent_id> <hostname>
Serveur → Client :   OK

Client → Serveur :   REPORT <agent_id> <timestamp> <cpu_pct> <ram_mb>
Serveur → Client :   OK

Client → Serveur :   BYE <agent_id>
Serveur → Client :   OK
```

## Sécurité et règles

- 1 seule connexion autorisée par adresse IP.
- Maximum 5 requêtes par 10 secondes (rate limiting).
- Bannissement automatique 60 secondes après 3 violations.
- Validation du timestamp (tolérance ±12s).

## Tester avec plusieurs agents

Ouvrir plusieurs terminaux et lancer `python client.py` dans chacun avec des identifiants différents (agent1, agent2, agent3...).

## Publication sur GitHub — conseils rapides

- Ajoutez `miniprojet.doc` et ce dépôt sur GitHub.
- Rédigez un petit `LICENSE` (MIT est une option simple).
- Ajoutez des exemples d'exécution et captures d'écran si possible.

## Contribution

Contributions et améliorations bienvenues (gestion d'identifiants, stockage persistant, interface web, tests automatisés).

## Contact

Pour toute question, ouvrez une issue sur le dépôt GitHub ou contactez l'auteur.

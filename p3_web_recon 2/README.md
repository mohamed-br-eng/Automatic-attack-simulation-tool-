# P3 — Reconnaissance web et indicateurs d'injection

Prototype autonome pour le PFE Automatic Attacks Simulation Tool. **Limité à localhost** et à un laboratoire autorisé. Ne constitue pas un scanner de vulnérabilités complet.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Démonstration (deux terminaux)

Terminal A : `python lab.py`

Terminal B : `python main.py --url http://127.0.0.1:8008/ --i-have-authorization --output findings.json`

Tests : `python -m pytest -q`

## Modules

- `crawler` : parcours BFS, liens et formulaires, vérification de robots.txt.
- `fuzzer` : recherche limitée de cinq chemins sensibles; HTTP 200 est un **indice**, pas une preuve.
- `headers` : contrôle de quelques en-têtes HTTP.
- `fingerprint` : collecte de signatures serveur et cookies.
- `sqli` : recherche non destructive de messages d'erreur SQL sur paramètres GET.
- `xss` : canari inerte pour déceler la réflexion, **sans confirmer une exécution JavaScript**.
- `cmdi` : emplacement réservé aux tests Command/NoSQL, **non implémentés**.

## Intégration avec P1

Remplacer les définitions de `core.py` par les contrats définitifs `AttackPlugin`, `Target`, `Context`, `Finding` de P1; préserver la signature `async run(target, ctx) -> list[Finding]`. `Finding` utilise `cvss_vector='N/A'` tant qu'aucun calcul CVSS n'a été effectué. Ne pas présenter les sévérités heuristiques comme des scores CVSS 4.0.

## Limites

Pas de SQLi boolean/time-based, ni de confirmation XSS headless, ni de tests Command/NoSQL actifs. Les requêtes ne suivent pas les redirections; un contrôle de scope supplémentaire est requis avant toute extension hors localhost. Pas de tests contre des cibles publiques. Le quota est partagé entre plugins. Des résultats vides ne prouvent pas l'absence de vulnérabilité.

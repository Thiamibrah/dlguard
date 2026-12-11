# dlguard

[![tests](https://github.com/Thiamibrah/dlguard/actions/workflows/tests.yml/badge.svg)](https://github.com/Thiamibrah/dlguard/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

> Trie et sécurise ton dossier Téléchargements en une commande.

![Démo de dlguard](docs/demo.gif)

Ton dossier `Downloads` est plein de zip jamais ouverts, d'installeurs dont tu ne te souviens plus
et de doublons ? **dlguard** les trouve, vérifie que les exécutables sont dignes de confiance
et nettoie pour toi, sans rien supprimer définitivement (tout passe par la Corbeille).

Rapide et hors ligne : la vérification des signatures appelle directement l'API Windows
(`WinVerifyTrust`), sans PowerShell ni requête réseau. Environ 150 fichiers analysés en ~12 s,
même sur une connexion lente.

## Ce que fait dlguard

- 📦 **Archives oubliées** : repère les zip/rar/7z jamais extraits et résume leur contenu (lecture du README, sans extraction).
- 🛡️ **Exécutables douteux** : vérifie la **signature numérique** (Authenticode), le **site d'origine**
  du téléchargement (flux NTFS `Zone.Identifier`) et détecte les pièges classiques (double extension
  `facture.pdf.exe`, fichier non signé au nom aléatoire…).
- 🧹 **Fichiers vides et doublons** : détection par empreinte SHA-256, puis nettoyage vers la Corbeille.
  Les dépendances de projets (`lib/`, `dist/`, `target/`…) ne sont jamais touchées.

## Installation

```bash
pip install git+https://github.com/Thiamibrah/dlguard
```

Windows 10/11, Python 3.10+. (La vérification des signatures et de l'origine utilise des
fonctions propres à Windows ; le reste fonctionne partout.)

## Utilisation

```bash
dlguard scan                      # analyse Downloads, Desktop, Documents (lecture seule)
dlguard scan D:\Archives --json rapport.json
dlguard clean --empty --dups      # envoie fichiers vides et doublons à la Corbeille (avec confirmation)
```

## Niveaux de risque

| Niveau | Signification |
|---|---|
| ok | signé et valide, ou rien d'anormal |
| attention | non signé ou origine inconnue : vérifie avant de lancer |
| suspect | signature invalide, double extension, non signé avec nom aléatoire… |
| cassé | fichier vide, téléchargement raté |

dlguard ne remplace pas un antivirus : il t'aide à savoir **quoi** vérifier.

## Régénérer la démo

```bash
pip install pillow
python demo/make_gif.py   # crée un faux dossier Téléchargements et produit docs/demo.gif
```

## Licence

MIT

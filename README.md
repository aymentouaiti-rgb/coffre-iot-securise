# 🔐 Coffre IoT Sécurisé — Simulation d'attaques & Système de détection d'intrusion

Projet académique démontrant la sécurisation d'un système embarqué connecté (ESP32) contre des attaques réseau courantes, avec un système de détection d'intrusion temps réel basé sur le Machine Learning et des règles heuristiques.

Ce projet illustre deux dimensions complémentaires : la **conception firmware sécurisée** (systèmes embarqués) et la **détection/réponse aux intrusions** (cybersécurité).

---

## 🏗️ Architecture

```
┌─────────────────┐         MQTT / TLS (8883)        ┌───────────────────┐
│      ESP32       │◄─────────────────────────────────►│   Broker MQTT      │
│   (firmware/)     │                                    │   (Mosquitto)      │
│                   │                                    └─────────┬──────────┘
│  - Clavier 4x4    │                                              │
│  - Servo-moteur   │        Topics MQTT :                 sniff du trafic (scapy)
│  - LEDs d'état    │        - coffre/commande (code)               │
└─────────────────┘        - coffre/etat (OUVERT/FERME)   ┌─────────▼──────────┐
                            - coffre/alerte (DDoS)         │  defense/           │
                                                            │  Système IDS/IPS    │
┌─────────────────┐                                        │  - Détection IA      │
│    attaques/      │────── simulations ───────────────────►│    (RandomForest)   │
│  - SYN flood       │      (sur réseau de test local)      │  - Règles heuristiques│
│  - Saturation MQTT │                                       │  - Blocage pare-feu  │
│  - Brute-force      │                                       │  - Kill processus    │
└─────────────────┘                                        └───────────────────┘
```

---

## 📁 Structure du dépôt

```
coffre-iot-securise/
├── firmware/
│   └── main.c              # Firmware ESP32 (ESP-IDF / FreeRTOS)
├── attaques/
│   ├── attaque.py          # SYN flood (threads, sockets bruts)
│   ├── attaque_saturation.py  # Saturation des connexions maintenues
│   └── brute-force.py      # Brute-force du mot de passe sur MQTT
├── defense/
│   ├── detect_complet.py   # Système de détection temps réel (IDS/IPS)
│   └── train_model.py      # Entraînement du modèle RandomForest
├── model.pkl                # Modèle entraîné (features TCP)
└── README.md
```

---

## ⚙️ Fonctionnement du coffre (firmware)

- **Double canal d'ouverture** : clavier matriciel 4x4 local, ou commande MQTT à distance.
- **Communication chiffrée** : MQTT over TLS (port 8883), authentification par identifiants — le trafic est illisible par un simple sniffer réseau.
- **Auto-fermeture non bloquante** : le coffre se referme seul après 5 s via une tâche FreeRTOS dédiée, sans bloquer la réception des commandes (interruption possible par un bouton FERMER).
- **Pilotage servo-moteur** via PWM (LEDC) pour l'ouverture/fermeture physique.
- **Retour visuel** par 3 LEDs (vert = fermé, rouge = ouvert, orange = erreur/alerte).

---

## 🗡️ Attaques simulées

| Script | Type | Principe |
|---|---|---|
| `attaque.py` | SYN flood | Ouverture/fermeture massive de connexions TCP brutes (200 threads) vers le port du broker, sans compléter le protocole MQTT. |
| `attaque_saturation.py` | Saturation de connexions | Maintien de ~40 connexions ouvertes en continu pour occuper les créneaux `max_connections` du broker et bloquer les clients légitimes. |
| `brute-force.py` | Brute-force applicatif | Énumération de toutes les combinaisons possibles du mot de passe et envoi sur le topic `coffre/commande` en MQTT. |

Ces attaques sont conçues pour être lancées sur un **réseau de test local, maîtrisé**, à des fins strictement pédagogiques.

---

## 🛡️ Système de détection & contre-mesures

Le script `detect_complet.py` tourne sur la machine hébergeant le broker et combine trois mécanismes :

1. **Détection par IA (SYN flood)** — Un modèle `RandomForestClassifier` (entraîné via `train_model.py` sur le dataset Edge-IIoTset, features : `tcp.connection.syn`, `synack`, `rst`, `fin`, `tcp.flags.ack`, `tcp.len`) classe le trafic agrégé chaque seconde. Des seuils fixes par IP (fenêtres courtes) permettent une réaction plus rapide que l'inférence du modèle seule.
2. **Détection de brute-force** — Parsing manuel des paquets MQTT `PUBLISH` capturés par `scapy` pour extraire le topic ciblé ; comptage des tentatives par IP sur deux fenêtres temporelles (rythme rapide et rythme lent).
3. **Détection d'attaquant local** — Analyse des processus (`psutil`) pour repérer et arrêter un processus ouvrant un nombre anormal de connexions vers le broker, y compris si l'attaque provient de la machine hôte elle-même.

**Contre-mesures automatiques** : blocage temporaire de l'IP attaquante au pare-feu, arrêt du processus malveillant, et publication d'une alerte (`coffre/alerte`) relayée visuellement par l'ESP32 (LED orange clignotante).

---

## 🔒 Mécanismes de sécurité (synthèse)

- Chiffrement TLS de bout en bout sur le canal MQTT
- Authentification par identifiants sur le broker
- Verrouillage après échecs répétés (clavier et MQTT, 3 tentatives → 30 s de blocage)
- Détection d'intrusion temps réel (IA + règles)
- Réponse automatisée (pare-feu dynamique, kill de processus)

---

## ⚠️ Avertissement

Projet réalisé dans un cadre académique, sur un réseau de test isolé et maîtrisé. Les scripts d'attaque ne doivent être exécutés que contre des systèmes dont vous êtes propriétaire ou pour lesquels vous avez une autorisation explicite.

---

## 🧰 Technologies

`ESP32` · `ESP-IDF / FreeRTOS` · `C` · `MQTT / TLS` · `Python` · `scapy` · `scikit-learn (RandomForest)` · `psutil` · `Mosquitto`

---

## Auteur

Aymen Touaiti — Étudiant ingénieur en Infotronique, spécialité Systèmes Embarqués, ENI Carthage.

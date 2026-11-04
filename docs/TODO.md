# Zephyr : liste des tâches et modèles à utiliser

Environnement : Linux uniquement (i7-11390H, g++ 13, pas de cmake système, pas de matériel ARM).
Windows et les tests Windows sont **exclus** de cette liste.

## Légende

**Difficulté**
- **S** : petit, moins d'une demi-journée.
- **M** : 1 à 2 jours, changement localisé avec tests.
- **L** : 3 jours ou plus, ou conception transverse.

**Modèle**
- **Haiku 5.5** : tâche mécanique, faible risque (docs, scripts, CI, helpers purs).
- **Sonnet 5.5** : implémentation avec tests, ou conception déjà écrite.
- **Opus 5.5** : conception à risque (protocole, sécurité, concurrence, diagnostic de perf).

Les préfixes `A`, `B`, `D`, `E`, `F` des workstreams de `OPTIMIZATION_PLAN_V2.md` ne doivent pas être confondus avec les fonctionnalités F1 à F10 de la feuille de route.

## Fait récemment

- [x] CI Linux : `make-release`, `make-sanitize` (Debug, ASan + UBSan), `cmake-release` (`.github/workflows/ci.yml`).
- [x] Makefile : variable `SANITIZE` (build séparé dans `build/make/<build>-san`).
- [x] Vérifié localement : 85/85 tests en Release, 85/85 en Debug ASan + UBSan, `ctest` CMake OK.
- [x] `zephyr/extras` (en-têtes seuls) : delta (`delta.hpp`), interpolation de snapshots (`interpolation.hpp`), synchro d'horloge (`clock_sync.hpp`), RPC (`rpc.hpp`), coroutines (`coro.hpp`), avec `tests/test_extras.cpp`.
- [x] Réception UDP : `unordered_done` ordonné modulo 2^32 (les compteurs de messages bouclent).
- [x] F4 : simulateur de réseau (`NodeConfig::simulation` : perte, latence, gigue, duplication, réordonnancement, bande passante), `src/netsim.hpp`.
- [x] Test des compteurs de messages qui bouclent (`NodeConfig::first_message_id`, aide de test) ; `unordered_done` ordonné modulo 2^32.
- [x] Fuzzing des parseurs : `fuzz/` (libFuzzer avec clang, rejeu avec g++ : `make fuzz-replay`) + tests aléatoires/mutés dans la suite.
- [x] `Node::peer_stats()` : RTT lissé/min, perte, octets, débit de livraison estimé (UDP).
- [x] `zephyr/extras` : delta (`delta.hpp`), interpolation de snapshots (`interpolation.hpp`), synchro d'horloge (`clock_sync.hpp`), RPC (`rpc.hpp`), coroutines (`coro.hpp`).
- [x] Vérifié : 119/119 tests en Release et en Debug ASan + UBSan, tout en loopback.

## 1. Mesures et documentation

| Tâche | Difficulté | Modèle |
|---|---|---|
| Mettre à jour `TEST_REEL.md` (version du protocole 1 → 5, exemples de sortie) | S | Haiku 5.5 |
| Ajouter une note « remplacé par V2 » en tête de `PERFORMANCE_PLAN.md` | S | Haiku 5.5 |
| Instrumenter le handshake étape par étape (I1 : tours, signatures, vérifications) | S | Haiku 5.5 |
| Re-mesurer `scene-loss` en état rapide, après le correctif `ToEnd` (machine calme) | S | Haiku 5.5 |
| Relancer `zephyr_compare --repeat 3`, mettre à jour `COMPARISON.md` (vérifier d'abord que le binaire compile sous Linux) | M | Sonnet 5.5 |
| Profiler udp fiable à 60 FPS, TCP bulk et gain de `Deferred` (`perf`) | M | Sonnet 5.5 |
| Test « numéros de paquets qui bouclent » (wrap) | S | Sonnet 5.5 |
| Fuzzing des parseurs (en-tête, trames, acks, handshake) : libFuzzer ou AFL | M | Sonnet 5.5 |
| Ajouter TSan à la CI (avec `setarch -R`) — nouveau, optionnel | S | Haiku 5.5 |
| Ajouter la section sanitizers au README — nouveau | S | Haiku 5.5 |

## 2. Corrections (fix)

| Tâche | Difficulté | Modèle |
|---|---|---|
| A8 : un récepteur UDP qui perd une époque entière ne peut pas rattraper. Conception : dériver quelques époques à l'avance sans ouvrir la porte aux paquets forgés | M | Opus 5.5 (design), puis Sonnet 5.5 (code) |
| D4 reste : décompression, acks, réassemblage et retransmissions encore sous `mutex_` | L | Opus 5.5 |
| Vérifier si la limite de 16 plages d'ack pose un problème réel (à confirmer par mesure avant de toucher au code) | S | Sonnet 5.5 |

## 3. Optimisations (Linux)

| Tâche | Difficulté | Modèle | Gain attendu |
|---|---|---|---|
| Réutiliser le tampon de lot UDP (coût fixe d'un aller-retour) | S | Sonnet 5.5 | Petit, sur les aller-retours |
| A5 : `seal_batch()` / `open_batch()` | S-M | Sonnet 5.5 | 32 B : ~50 → ~20 ns |
| A7 : chemin VAES / AVX-512, vérifié contre les vecteurs OpenSSL | M | Sonnet 5.5 | Bulk et 1 400 B |
| K6 pour UDP : chiffrer depuis le tampon utilisateur, sans copie | M | Sonnet 5.5 | Quelques % |
| H1 : `Node::acquire_buffer()`, écriture directe dans le tampon d'envoi | M | Sonnet 5.5 | Coût d'envoi |
| H3 : vues directes dans le tampon de réception (mode callback) | M-L | Sonnet 5.5 | Copies évitées |
| G2 : `recvmmsg` + `UDP_GRO` sous Linux, avec repli | M | Sonnet 5.5 | Faible (P2.4 jugé peu rentable) |
| `sendmmsg` pour les lots de paquets de tailles différentes | S-M | Sonnet 5.5 | Linux seulement |
| Packer les floods `Inline` (`end_frame()` ou paquet ouvert quand la fenêtre est pleine) | M | Sonnet 5.5 | Floods inline |
| Coût du réveil `eventfd` sur un envoi `Queued` (1,1–4,8 µs) : réveil plus léger ou `spin_before_sleep` mesuré | M | Sonnet 5.5 | Coût d'envoi |
| Coût par message du flood `Deferred` fiable 40 B (0,74× de la référence) : diagnostic `perf` puis correction | M-L | Opus 5.5 | Débit fiable |
| C1 : file d'envoi sans verrou (MPSC), seulement si le profil le demande | M | Opus 5.5 | Contention |
| D1 : `connect`, `disconnect` et envois inline comme commandes du thread I/O | L | Opus 5.5 | Refactor de concurrence |
| I2 : vérification Ed25519 plus rapide ou en parallèle | M | Opus 5.5 | Handshake |
| A6 : AEGIS-128L (suite 0x03, nonce 128 bits) | L | Opus 5.5 | Brouillon CFRG, changement de format |

## 4. Protocole et transport

| Tâche | Difficulté | Modèle | Remarque |
|---|---|---|---|
| B5 : découverte du MTU (taille par pair, sondes en PADDING, repli) | M-L | Opus 5.5 (design), Sonnet 5.5 (code) | Change le format, donc bump de version |
| A3 ARM64 : AES matériel (vaeseq, vmull_p64) | L | Opus 5.5 | Non vérifiable ici (pas de matériel ARM) |
| Contrôle de congestion (cwnd, Cubic ou BBR-lite) — workstream F1 | L | Opus 5.5 | |
| Pacing, désactivé si srtt < 1 ms — workstream F2 | M | Sonnet 5.5 | Après le contrôle de congestion |
| Estimation de bande passante exposée dans `PeerStats` — workstream F3 | M | Sonnet 5.5 | |
| Signaler la contre-pression au lieu de jeter en silence — workstream F4 | S-M | Sonnet 5.5 | |
| I3 : reprise de session (ticket, 0,5 RTT de données) | L | Opus 5.5 | Sécurité |

## 5. Fonctionnalités (feuille de route F1 à F10)

| Tâche | Difficulté | Modèle | Remarque |
|---|---|---|---|
| F1 : rendez-vous UDP et serveur `zephyr_rendezvous` | L | Opus 5.5 (design), Sonnet 5.5 (code) | Prioritaire pour l'architecture cible. Simuler le NAT avec des namespaces si possible |
| F2 : relais de secours type DERP | L | Opus 5.5 | Partage le tunnel de la section 6 |
| F3 : IPv6 et double pile, Happy Eyeballs | L | Sonnet 5.5 | Testable sur `::1` |
| F4 : simulateur de réseau (latence, gigue, duplication, réordonnancement, bande passante) | M | Sonnet 5.5 | Étend `udp_loss_simulation` |
| F6 : priorités et poids des canaux | M-L | Sonnet 5.5 | Ordonnanceur à équité |
| F7 : PMTU | voir B5 | — | |
| F8 : ABI C stable | M | Opus 5.5 (surface), Sonnet 5.5 (code) | |
| F8 : liaisons Python (ctypes), puis Rust et C# | S-M | Haiku 5.5 ou Sonnet 5.5 | Après l'ABI C |
| F9 : jetons signés et expirables, TOFU, révocation | L | Opus 5.5 | Sécurité |
| F10 : migration de connexion (changement d'adresse) | L | Opus 5.5 | Validation de chemin |
| F10 : découverte LAN (mDNS ou diffusion) | S-M | Sonnet 5.5 | |
| Flux et transfert de fichiers (reprise, contrôle de flux) | L | Sonnet 5.5 | À découper en étapes |
| RPC léger (identifiants, délais) | M | Sonnet 5.5 | |
| Synchronisation d'horloge entre pairs | M | Sonnet 5.5 | Algorithme connu |
| Adaptateurs coroutines (`co_await node.receive()`) | M | Sonnet 5.5 | C++20 |
| `zephyr/extras` : quantification (position, quaternion « smallest three ») | S | Haiku 5.5 | Fonctions pures |
| `zephyr/extras` : compression par delta, interpolation de snapshots | M | Sonnet 5.5 | |
| Passerelle WebRTC / WebTransport | L | Opus 5.5 | |

## 6. Chemin optimal (`TODO_PATH_OPTIMIZATION.md`, rien commencé)

| Tâche | Difficulté | Modèle | Dépend de |
|---|---|---|---|
| 1. Exposer `PeerStats` (RTT, perte, débit estimé) | M | Sonnet 5.5 | F3 / workstream F3 |
| 2. Introductions : A présente C à B | M | Sonnet 5.5 | F1 |
| 3. Échange des mesures RTT entre pairs | M | Sonnet 5.5 | 1 et 2 |
| 4. Tunnel relais (datagrammes opaques, en-tête de routage, limite de sauts) | L | Opus 5.5 | F2 |
| 5. Choix de route et hystérésis (20 % et 10 ms) | M | Opus 5.5 | 1 à 4 |
| 6. Mode `Bandwidth` (arbre de relais) | L | Opus 5.5 | 5 |
| Tests : matrice RTT simulée, repli, pas de battement, relais qui ne peut pas modifier le contenu, `allow_relay = false`, limite de sauts | M | Sonnet 5.5 | Chaque étape |

## Ordre conseillé

1. Haiku 5.5 : les docs (section 1) et la CI TSan.
2. Sonnet 5.5 : les mesures et profils, puis les optimisations de la section 3 qui sont sûres.
3. Opus 5.5 : conception de A8, F1 et B5 avant que Sonnet les implémente.
4. Sonnet 5.5 : F1 et F3 après conception, puis la section 6 étapes 1 à 3.

## Hors de portée pour l'instant

- Tout ce qui est Windows (E4 minuterie haute résolution, IOCP, URO, build et tests).
- A3 ARM64 : pas de matériel pour valider, à reporter.
- `zephyr_compare` : à vérifier avant de planifier (le binaire peut ne pas compiler sous Linux).

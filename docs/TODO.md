# Zephyr : liste des tâches et modèles à utiliser

État vérifié contre le code de `master` (recherche dans `src/`, `include/`, `tests/`, `.github/`), pas seulement contre
les autres documents.

Environnement : Linux uniquement (i7-11390H, g++ 13, pas de cmake système, pas de matériel ARM, réseau restreint : les
tests restent sur loopback). Windows et les tests Windows sont **exclus** de cette liste.

## Légende

**Difficulté**
- **S** : petit, moins d'une demi-journée.
- **M** : 1 à 2 jours, changement localisé avec tests.
- **L** : 3 jours ou plus, ou conception transverse.

**Modèle**
- **Haiku 5.5** : tâche mécanique, faible risque (docs, scripts, CI, helpers purs).
- **Sonnet 5.5** : implémentation avec tests, ou conception déjà écrite.
- **Opus 5.5** : conception à risque (protocole, sécurité, concurrence, diagnostic de perf).

Les préfixes `A`, `B`, `D`, `E`, `F`… des workstreams de `OPTIMIZATION_PLAN_V2.md` ne doivent pas être confondus avec les
fonctionnalités F1 à F10 de la feuille de route.

## Déjà fait (vérifié dans le code)

| Sujet | Où |
|---|---|
| CI Linux (Makefile, CMake g++ et clang, ASan + UBSan, TSan en `continue-on-error`, libFuzzer, bindings) | `.github/workflows/ci.yml` |
| Fuzzing des parseurs (en-tête, corps de trames, handshake, rendez-vous, relais, STUN, invitation, endpoint) | `fuzz/`, `tests/test_fuzz.cpp`, `docs/FUZZING.md` |
| Test du compteur de canal 16 bits qui boucle | `reliable_order_survives_the_16_bit_channel_counter_wrap` |
| Compteurs de messages 32 bits : `unordered_done` ordonné modulo 2^32 | `WrapLess` dans `src/node_impl.hpp` (sans test dédié, voir « À corriger ») |
| A8 : rekeying, limite d'intégrité | `tests/test_rekey.cpp` (reste : rattrapage d'époque, plus bas) |
| E4 Linux (minuterie fine, timerfd), K6 TCP, C1 file de transfert, D2 | `OPTIMIZATION_PLAN_V2.md` |
| Trame `ToEnd` et correctif des messages de 1351 à 1358 o | `OPTIMIZATION_PLAN_V2.md` |
| B5 / F7 : découverte du MTU (protocole 6) | `src/mtu.cpp`, `tests/test_mtu.cpp` |
| Contrôle de congestion, pacing (optionnel), `Node::peer_stats` (F1, F2, F3 du workstream F) | `src/congestion.hpp`, `Node::peer_stats` |
| F1 : rendez-vous UDP et serveur `zephyr_rendezvous` | `src/rendezvous*.cpp`, `docs/TODO_RENDEZVOUS.md` |
| F2 : relais (datagrammes chiffrés transmis tels quels) | `src/relay*.cpp`, `tests/test_relay*.cpp` |
| F3 : IPv6, double pile, Happy Eyeballs (UDP et TCP) | `tests/test_ipv6.cpp` |
| F4 : simulateur de réseau (`conditioner`) et `zephyr_netem` | `src/conditioner.*`, `probe/netem.cpp` |
| F6 : priorités et poids des canaux (lanes) | `src/lanes.hpp`, `tests/test_lanes.cpp` |
| F8 : API C stable `zephyr_c.h` + liaisons Python, C#, Rust | `src/c_api.cpp`, `bindings/` |
| F9 : invitations signées, expirables, révocables | `include/zephyr/invitation.hpp`, `rendezvous.hpp` |
| F10 : migration de connexion, `probe_path`, avis de déplacement via le relais | `tests/test_migration.cpp`, `test_path_probe.cpp` |
| F10 : découverte LAN par diffusion UDP | `include/zephyr/lan_discovery.hpp` |
| Synchronisation d'horloge entre pairs | `Node::sync_clock`, `Node::peer_clock`, `docs/LANES_AND_CLOCK.md` |
| `zephyr/extras` : delta, interpolation de snapshots, RPC, coroutines (`Task`, `AsyncInbox`, `AsyncConnector`) | `include/zephyr/extras/`, `tests/test_extras.cpp` |

## À corriger ou terminer

| Tâche | Difficulté | Modèle |
|---|---|---|
| `extras/clock_sync.hpp` fait double emploi avec `Node::sync_clock` : le supprimer, ou le garder comme calcul pur et le dire dans le README | S | Haiku 5.5 |
| Test dédié du bouclage 32 bits des compteurs de messages (il faut une aide de test pour démarrer les compteurs près de 2^32) | S | Sonnet 5.5 |
| `TEST_REEL.md` : l'exemple de sortie dit « protocol 2 », le protocole est à 6 | S | Haiku 5.5 |
| `PERFORMANCE_PLAN.md` : ajouter en tête une note « remplacé par V2 » (il dit « Status: applied ») | S | Haiku 5.5 |
| README : section sanitizers et fuzzing (commandes de la CI : `make BUILD=asan CXXFLAGS=… SYSLIBS=…`, `-DZEPHYR_BUILD_FUZZERS=ON`) ; le Makefile n'a pas de variable `SANITIZE` | S | Haiku 5.5 |
| CI : le workflow n'a jamais tourné sur GitHub ; macOS jamais essayé ; le job TSan est tolérant car un test d'acks est sensible au ralentissement | S | Haiku 5.5 |
| Fuzzing : le traitement d'un paquet après déchiffrement n'est pas couvert (`FUZZING.md`) | M | Sonnet 5.5 |
| `zephyr_compare` n'est pas dans le dépôt (`bench/compare/` est ignoré par `.gitignore`) : le versionner ou abandonner `COMPARISON.md` | S | Haiku 5.5 |
| I1 : instrumenter le handshake (tours, signatures, vérifications) | S | Haiku 5.5 |
| Limite de 16 plages d'ack : le test de rafale a été ajusté (commit 4f1efd6), mais rien n'a été mesuré sous forte perte et réordonnancement avec le `conditioner` | S | Sonnet 5.5 |
| A8 reste : un récepteur UDP qui perd une époque entière ne peut pas rattraper. Dériver quelques époques à l'avance sans ouvrir la porte aux paquets forgés | M | Opus 5.5 (design), puis Sonnet 5.5 (code) |
| D4 reste : décompression, acks, réassemblage et retransmissions encore sous `mutex_` | L | Opus 5.5 |

## Mesures (machine calme, tout en loopback)

| Tâche | Difficulté | Modèle |
|---|---|---|
| Re-mesurer `scene-loss` en état rapide après le correctif `ToEnd` | S | Haiku 5.5 |
| Profiler (`perf`) udp fiable à 60 FPS, TCP bulk, gain de `Deferred` | M | Sonnet 5.5 |
| Relancer la comparaison `--repeat 3` et mettre à jour `COMPARISON.md` (dépend de la ligne `zephyr_compare` ci-dessus) | M | Sonnet 5.5 |

## Optimisations (Linux), toutes encore à faire

Vérifié par recherche dans `src/` et `include/` : ni `seal_batch`, ni VAES/AVX-512, ni `acquire_buffer`, ni `recvmmsg`,
`UDP_GRO` ou `sendmmsg`, ni `end_frame`, ni AEGIS n'existent.

| Tâche | Difficulté | Modèle | Gain attendu |
|---|---|---|---|
| Réutiliser le tampon de lot UDP (coût fixe d'un aller-retour) | S | Sonnet 5.5 | Petit |
| A5 : `seal_batch()` / `open_batch()` | S-M | Sonnet 5.5 | 32 B : ~50 → ~20 ns |
| A7 : chemin VAES / AVX-512, vérifié contre les vecteurs OpenSSL | M | Sonnet 5.5 | Bulk et 1 400 B |
| K6 pour UDP : chiffrer depuis le tampon utilisateur | M | Sonnet 5.5 | Quelques % |
| H1 : `Node::acquire_buffer()` | M | Sonnet 5.5 | Coût d'envoi |
| H3 : vues directes dans le tampon de réception (mode callback) | M-L | Sonnet 5.5 | Copies évitées |
| G2 : `recvmmsg` + `UDP_GRO`, avec repli (la mesure G0 a jugé le gain faible) | M | Sonnet 5.5 | Faible |
| `sendmmsg` pour les lots de paquets de tailles différentes | S-M | Sonnet 5.5 | Linux seulement |
| Packer les floods `Inline` (`end_frame()` ou paquet ouvert fenêtre pleine) | M | Sonnet 5.5 | Floods inline |
| Coût du réveil `eventfd` sur un envoi `Queued` : réveil plus léger ou `spin_before_sleep` mesuré | M | Sonnet 5.5 | Coût d'envoi |
| Coût par message du flood `Deferred` fiable 40 B (0,74× de la référence) : `perf` puis correction | M-L | Opus 5.5 | Débit fiable |
| C1 : file d'envoi sans verrou (MPSC), seulement si le profil le demande | M | Opus 5.5 | Contention |
| D1 : `connect`, `disconnect` et envois inline comme commandes du thread I/O | L | Opus 5.5 | Refactor |
| I2 : vérification Ed25519 plus rapide ou en parallèle | M | Opus 5.5 | Handshake |
| A6 : AEGIS-128L (suite 0x03, nonce 128 bits) | L | Opus 5.5 | Brouillon CFRG, changement de format |

## Protocole et transport (reste)

| Tâche | Difficulté | Modèle | Remarque |
|---|---|---|---|
| A3 ARM64 : AES matériel | L | Opus 5.5 | Non vérifiable ici |
| Signaler la contre-pression au lieu de jeter en silence (workstream F4) | S-M | Sonnet 5.5 | Seul `WouldBlock` existe aujourd'hui |
| I3 : reprise de session (ticket, 0,5 RTT de données) | L | Opus 5.5 | Sécurité |

## Fonctionnalités (reste)

| Tâche | Difficulté | Modèle | Remarque |
|---|---|---|---|
| F9 : TOFU (aucun code trouvé ; jetons signés et révocation sont faits) | M | Opus 5.5 | Sécurité |
| Flux et transfert de fichiers avec reprise et contrôle de flux (il n'y a que l'exemple `file_transfer.cpp`) | L | Sonnet 5.5 | À découper en étapes |
| `zephyr/extras` : quantification (position, quaternion « smallest three »), fonctions pures | S | Haiku 5.5 | Absent |
| Validation sur réseau réel (VPS, vrai NAT, CGNAT, IPv6 réel, déplacement) | — | Humain | Voir `TEST_REEL.md`, « Tests qui demandent une personne » |
| Rendez-vous : NAT simulé avec des namespaces (les tests actuels utilisent de faux NAT en mémoire) | M | Sonnet 5.5 | Seulement si le réseau le permet |
| Passerelle WebRTC / WebTransport | L | Opus 5.5 | |

## Chemin optimal (`TODO_PATH_OPTIMIZATION.md`)

Le relais (F2) et `peer_stats` existent. Rien du reste n'est commencé : pas de `path_optimization`, pas de `allow_relay`,
pas d'échange de mesures entre pairs.

| Tâche | Difficulté | Modèle | Dépend de |
|---|---|---|---|
| 2. Introductions : A présente C à B (le rendez-vous le fait pour deux inconnus, pas entre pairs déjà connectés) | M | Sonnet 5.5 | F1 |
| 3. Échange des mesures RTT entre pairs | M | Sonnet 5.5 | 2 |
| 4. Tunnel relais via un pair (en-tête de routage, limite de sauts), à bâtir sur `relay.hpp` | L | Opus 5.5 | F2 |
| 5. Choix de route et hystérésis (20 % et 10 ms) | M | Opus 5.5 | 2 à 4 |
| 6. Mode `Bandwidth` (arbre de relais) | L | Opus 5.5 | 5 |
| Tests : matrice RTT simulée, repli, pas de battement, relais qui ne peut pas modifier le contenu, `allow_relay = false`, limite de sauts | M | Sonnet 5.5 | Chaque étape |

## Ordre conseillé

1. Haiku 5.5 : les corrections de documentation et de CI de « À corriger ou terminer ».
2. Sonnet 5.5 : le test de bouclage, la mesure des plages d'ack, les mesures et profils, puis les optimisations sûres.
3. Opus 5.5 : conception de A8 (rattrapage d'époque), puis du chemin optimal et de TOFU.
4. Sonnet 5.5 : contre-pression, flux/fichiers, étapes 2 et 3 du chemin optimal.

## Hors de portée pour l'instant

- Tout ce qui est Windows (E4 minuterie haute résolution, IOCP, URO, build et tests).
- A3 ARM64 : pas de matériel pour valider.
- Tout test qui sort de la loopback.

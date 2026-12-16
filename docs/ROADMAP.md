# Zephyr : feuille de route

Ce document dit ce qui reste à faire, ce qui est fait, et ce qui a été essayé puis abandonné. Pour le fonctionnement du
protocole, voir [PROTOCOL.md](PROTOCOL.md). Pour les tests manuels sur de vrais réseaux, voir [TEST_REEL.md](TEST_REEL.md).

## État de vérification

- Les suites automatiques (`zephyr_tests`) passent sur Linux (g++ 11 à 13, ASan, UBSan, TSan) et sur Windows (MSVC
  Release, 238/238 sur trois passes, le 2026-12-01). TSan a été relancé le 2026-12-15 (Docker, Ubuntu 24.04, g++,
  250/250, aucune alerte), après `quantize.hpp`, `known_peers.hpp`, A8 et le correctif des envois `Queued`.
- Le workflow `.github/workflows/ci.yml` a tourné sur GitHub pour la première fois le 2026-12-01 (PR #2). macOS
  (`macos-15`) y compile et passe la suite depuis ce jour ; le job reste non bloquant tant qu'il n'a pas fait ses
  preuves.
- Toute fonctionnalité marquée « faite » est testée sur loopback ou avec des faux pairs. Les points qui demandent un
  vrai réseau sont listés plus bas.

## Ouvert

Par ordre de priorité pour le cas d'usage (jeu, synchronisation d'état entre deux PC).

### Validation sur vrais réseaux (tests humains)

Procédures et résultats attendus dans [TEST_REEL.md](TEST_REEL.md), section « Tests qui demandent une personne ».

Déjà vérifié le 2026-12-16 dans le laboratoire de NAT (`tests/natlab/`, vrais NAT Linux en espaces de noms Docker, voir
TEST_REEL.md) : rendez-vous, hole punching entre deux NAT « cone », détection de NAT symétrique, relais en secours, MTU
réduit à 1 280. Ces lignes restent à refaire sur de vraies connexions (opérateurs, box), mais la logique est validée.

- Serveur de rendez-vous sur un VPS entre deux connexions domestiques.
- Détection de NAT symétrique (box, puis 4G/5G en CGNAT).
- Relais : session derrière un NAT symétrique, puis Wi-Fi vers 4G avec session relayée.
- Hole punching manuel et hairpin NAT (deux PC derrière la même box). Le test d'adresse locale n'est pas validé.
- STUN propre, maintien du NAT pendant 2 minutes d'attente.
- IPv6 réel. Le double pile n'a été testé que sur loopback.
- Migration Wi-Fi vers 4G, changement d'antenne, NAT qui change de port, les deux pairs bougeant ensemble.
- MTU réduit (VPN, PPPoE, 4G).
- Découverte LAN avec isolation des clients Wi-Fi.
- Synchronisation d'état (`--scene`) sur le chemin percé : 10 minutes ou plus, à plusieurs heures. Regarder les *stalls*
  et le p99 du RTT, pas la moyenne.

### Rendez-vous et relais

- Simuler des NAT avec des namespaces (les tests actuels utilisent de faux NAT en mémoire). M, Sonnet. Seulement si le
  réseau de la machine le permet.
- Relais : le client du relais tourne dans son propre thread, joint par loopback, ce qui ajoute deux sauts UDP par sens
  (≈ 60 µs par aller-retour, voir PROTOCOL section 9). Le passer dans le thread réseau du nœud. Seulement si ce coût
  compte face au détour réel par le relais. M, Sonnet.
- Relais : un seul thread, un `sendto` par datagramme (≈ 200 MiB/s sur loopback). `sendmmsg`, lecture par lots, ou
  plusieurs sockets avant d'héberger du transfert de masse. M, Sonnet.
- Relais : transport TCP pour les réseaux qui bloquent l'UDP. L, Sonnet.
- Invitations : la poignée de main directe ne transporte pas l'invitation (un nœud joint sans serveur décide avec
  `trusted_peers` / `on_authenticate`). Invitations présentées au relais. Listes de révocation partagées entre serveurs.
  M, Opus (sécurité).
- Découverte LAN : IPv6 (multicast `ff02::`), compatibilité mDNS/DNS-SD, annonce sur chaque interface d'une machine à
  plusieurs cartes. M, Sonnet.

### Protocole et transport

- **D4, reste.** La décompression, les acquittements, le réassemblage et les retransmissions tournent encore sous
  `mutex_`. L, Opus.
- **Reprise de session par ticket** (I3, 0,5 RTT de données). L, Opus (sécurité).
- **Ed25519 plus rapide** ou vérification en parallèle (I2). La vérification coûte environ 105 µs, c'est le plus gros
  poste du handshake. M, Opus.
- **ARM64 : AES matériel** (A3). Instructions `vaeseq`/`vmull_p64`, détection par `getauxval` ou
  `IsProcessorFeaturePresent`, vecteurs OpenSSL. Non vérifiable ici : L, Opus.
- **AEGIS-128L** comme suite `0x03` (A6). Changement de format, brouillon CFRG. L, Opus.
- **VAES / AVX-512** (A7). Estimation : 130 à 160 ns pour 1,400 B. M, Sonnet.

### Performance (à mesurer avant d'implémenter)

- Re-mesurer `scene-loss` sur machine calme après le correctif `ToEnd` (les 1,360 B coupés en deux paquets ont été
  corrigés). S, Haiku.
- Profiler (`perf`) : flood UDP fiable à 60 FPS, TCP bulk, coût de `Deferred`. M, Sonnet.
- Flood `Deferred` fiable 40 B : 0,74× de la référence a3239e3 (empaquetage par pièces). Coût par message sur les trois
  threads, sans point chaud unique. M-L, Opus.
- Paquets `Inline` : un flood d'envois `Inline` de petits messages paie un appel système par message. Il faut `Queued`,
  `Deferred`, ou un futur `end_frame()`. M, Sonnet.
- Réveil `eventfd` sur un envoi `Queued` : c'est maintenant le coût dominant de l'envoi. Réveil plus léger, ou
  `spin_before_sleep` mesuré (il consomme un cœur). M, Sonnet.
- `H1` : `Node::acquire_buffer()` pour écrire directement dans le tampon d'envoi. M, Sonnet.
- `H3` : vues directes dans le tampon de réception en mode callback. M-L, Sonnet.
- `K6` pour UDP : chiffrer depuis le tampon utilisateur. M, Sonnet. Gain estimé de quelques pour cent.
- `C1` : file d'envoi sans verrou (MPSC). Seulement si un profil le demande. M, Opus.
- `D1` : `connect`, `disconnect` et envois inline comme commandes du thread I/O. L, Opus.
- `D3` : événements par anneau SPSC. Ne convient pas en l'état (plusieurs producteurs). À laisser sauf preuve.
- `G2` : `recvmmsg` + `UDP_GRO` sur Linux, avec repli. Gain faible d'après la mesure G0. M, Sonnet.
- `G1` : URO (`WSARecvMsg` + `UDP_COALESCED_INFO`) ou RIO sur Windows. M, Sonnet.

### Chemin optimal (routage par un pair)

Le mode `Latency` est en grande partie fait en local (tests sur loopback, pas encore sur un vrai réseau). Reste le mode
`Bandwidth` et le branchement des pièces entre elles.

| # | Étape | État |
|---|---|---|
| 1 | Introductions : A présente C à B quand ils sont déjà connectés chacun à A | Fait : `Introductions` (`zephyr/extras/introductions.hpp`). A donne à B l'adresse vue de C et sa clé, et inversement ; les deux se connectent en perforation avec `expected_key` (un introducteur menteur ne peut qu'échouer). Refusé par défaut : le nœud doit fournir `accept`. Testé sur loopback (adresse publique réelle et NAT : à valider avec le laboratoire ou le VPS) |
| 2 | Échange des mesures RTT entre pairs | Fait : `RouteMonitor` (`zephyr/extras/routing.hpp`) |
| 3 | Tunnel relais via un pair | Fait : `PeerRelay` (`zephyr/peer_relay.hpp`, `allow_forwarding`, `accept_tunnels`, `may_forward`, débit limité par source, saut unique) |
| 4 | Choix de route avec hystérésis (20 % et 10 ms) | Fait : `choose_route` (`routing.hpp`) |
| 5 | Mode `Bandwidth` (arbre de relais), estimation du débit montant par pair | Reste (L, Opus) |
| 6 | Faire passer une session du chemin direct au tunnel et retour | Fait : `PeerRelay::endpoint_for` + `Node::probe_path` (même session, mêmes clés, aucun message perdu) et `extras/path_steward.hpp` (`PathSteward`) qui décide : silence du chemin direct (`PeerStats::silent_for`) → tunnel par le meilleur médiateur de la matrice RTT ; le chemin direct est réessayé à intervalle régulier et la session le reprend dès qu'il répond. Testé avec un chemin coupé puis rétabli. Non fait, volontairement : quitter un chemin direct qui marche pour un tunnel plus rapide |
| 7 | Tunnels sur loopback IPv6, pairs relais à travers un nœud qui n'écoute qu'en IPv6 | Reste (S) |

Principes retenus :

- **Chiffrement de bout en bout.** Le pair relais ne déchiffre rien : A et C gardent leur propre session.
- **Coût pour le relais.** Il paie l'envoi des deux sens. Un pair doit y consentir (`allow_forwarding`), l'application
  filtre les paires (`may_forward`) et le débit par source est limité.
- **Retransmissions de bout en bout.** Le relais ne garde aucun état de session.

Tests faits : tunnel de bout en bout dans les deux sens (message de 60 Ko compris), refus sans `allow_forwarding`,
refus par `may_forward`, refus côté C sans `accept_tunnels`, trames hostiles, fin des tunnels avec la session du relais,
matrice RTT, hystérésis, absence de bascule en boucle, route qui disparaît, mesures périmées, rapports mensongers.
Aussi testés : un pair relais qui altère un octet de chaque datagramme n'obtient aucune session, et la limite de débit
par source. Le passage d'une session qui tourne du direct au tunnel et retour est testé (50 messages fiables reçus une fois et dans l'ordre).

### Fonctionnalités restantes

| Fonctionnalité | Remarque | Difficulté | Modèle |
|---|---|---|---|
| Passerelle WebRTC / WebTransport | Pour atteindre les navigateurs. | L | Opus |
| Delta-compression des positions quantifiées (le delta octet par octet existe : `extras/delta.hpp`) | Réduit les octets, pas la latence. | M | Sonnet |

### Synchronisation d'état (`--scene`) : pistes

- Si le chemin réel montre une gigue côté Zephyr : la résolution de 1 ms du `WSAPoll` sur Windows est traitée (minuterie
  haute résolution), le délai de regroupement `Deferred` de 50 µs n'est pas utilisé par `LowLatency`, et un message de
  plus de ~1,350 B est fragmenté (une fragment perdue perd tout le message). Garder une mise à jour sous un paquet, ou la
  découper par zone d'intérêt.
- Contrôle de congestion, suite : pacing réel (étaler les paquets sur l'aller-retour, ce qui évite les rafales qui font
  partir HyStart trop tôt), redémarrage depuis une petite fenêtre après une longue inactivité, fenêtre partagée entre les
  pairs d'un nœud, fenêtre et RTT exposés dans `PeerStats` (déjà fait), pacing à partir d'une estimation de débit plutôt
  que `fenêtre / srtt`. À valider sur le vrai chemin, pas seulement avec `zephyr_netem`.

### Outillage

- **Comparaison avec les autres piles** : `bench/compare/` (`zephyr_compare`) est maintenant dans le dépôt, avec les liaisons ENet, QUIC, TLS et WebRTC. Les résultats bruts restent hors dépôt (`bench/results/`). À relancer sur machine calme pour mettre `COMPARISON.md` à jour. S.
- **Mesures de référence** à refaire sur machine calme avec le code actuel (voir « Critères de succès »).

## Sécurité : prochaines étapes (objectif de la bibliothèque : liberté maximale)

Fait : niveaux de protection, clé partagée (PSK), clé par message, rotation par nombre de paquets et par durée,
nouvel échange DH signé en cours de session (`Node::rekey`, `fresh_keys_every`, protocole 8 ; récupération après
compromission), voir `docs/PROTOCOL.md` section 6. Vérifié : 281 tests (Linux), 268 (Windows MSVC), TSan propre sur la suite complète, fuzz `session_frames` 90 s sans crash (1,9 M exécutions).

## Fait (résumé)

Le détail, le format et les mesures sont dans [PROTOCOL.md](PROTOCOL.md) et dans les tests cités ici.

| Sujet | Où |
|---|---|
| CI Linux : Makefile et CMake, g++ et clang, ASan, UBSan, TSan (non bloquant), libFuzzer, bindings, Windows, macOS | `.github/workflows/ci.yml` |
| Premier passage de la CI sur GitHub (PR #2) : courses de données dans deux tests, faux positif g++ 13, cible de fuzz qui interrogeait le DNS, portage macOS (`poll`, `IPV6_DONTFRAG`, `SO_REUSEPORT`) | PR #2 |
| Blocage fiable : une sonde qui trouve tout acquitté vidait la fenêtre sans relancer l'envoi ; la session restait figée avec sa réserve jusqu'au délai d'inactivité (≈ 1 passage sur 170 de `small_reliable_messages_…`, 0 sur 400 après ; `udp_rekey_under_loss_…`, l'autre test qui dépassait ses 60 s, 0 sur 250) | `src/udp.cpp` (`probe`) |
| Fuzzing des analyseurs (en-tête, trames, poignée de main, rendez-vous, relais, STUN, invitations, adresses) et des trames après déchiffrement (`session_frames`, libFuzzer, POSIX) | `fuzz/`, `tests/test_fuzz.cpp`, [FUZZING.md](FUZZING.md) |
| Compteurs 16 et 32 bits qui bouclent | `tests/test_core.cpp`, `WrapLess` |
| Contre-pression : `send_refused`, `on_error(WouldBlock)`, simulation de refus | `tests/test_hardening.cpp` |
| `sendmmsg` pour les paquets hors segmentation | `net::send_many`, `plan_calls` (`src/udp.cpp`) |
| AES-GCM matériel : contexte lu sur place, petits messages (32 B : 67 → 51 ns) | `src/crypto/aes_gcm.cpp` |
| Choix de suite à la poignée de main, protégé contre la rétrogradation | `tests/test_core.cpp` |
| Rotation des clés (époques de 2^22), limites d'intégrité, rejet des rejeux | `tests/test_rekey.cpp` (12 tests) |
| A8 : rattrapage d'époque (clés de trois époques d'avance, dérivées quand le cliquet avance) | `src/crypto/cipher.cpp`, `tests/test_rekey.cpp` |
| Réordonnancement : un paquet déclaré perdu puis acquitté est une fausse perte ; la réduction de fenêtre est annulée et les seuils s'adaptent (RFC 9002 6.1). Réordonnancement 3 % : 12 → 210 kmsg/s. `congestion_loss_tolerance` réglable | `src/udp.cpp` (`spurious_losses`), `src/congestion.hpp`, `tests/test_congestion.cpp`, `tests/test_features.cpp` |
| Bench `stress` : intégrité (contenu, ordre, rotation de clés forcée, pertes, réordonnancement), churn, RPC, transfert | `zephyr_bench --filter stress` |
| Rotation par durée (`rekey_interval`, `rotate_every(10min)`) et forme fluide `Security::shared_key(k).key_per_message().rotate_every(1000)` | `include/zephyr/node.hpp`, `tests/test_protection.cpp` |
| Politique de clés : une clé par message (MK(n) dérivée de la clé d'époque), époque réglable (1 paquet en TCP, 512 en UDP) | `src/crypto/cipher.cpp`, `tests/test_protection.cpp` |
| Clé partagée (PSK) par nœud ou par connexion, mêlée aux clés et aux signatures ; désaccord refusé avant l'établissement | `src/crypto/handshake.cpp`, `tests/test_protection.cpp` |
| Niveaux de protection par connexion : chiffré, authentifié seul (MAC), sans protection ; négocié et signé, sans repli | `include/zephyr/core/types.hpp` (`Protection`), `tests/test_protection.cpp` |
| Découverte du MTU (protocole 6) | `src/mtu.cpp`, `tests/test_mtu.cpp` |
| Contrôle de congestion CUBIC, HyStart, `peer_stats` | `src/congestion.hpp`, `tests/test_congestion.cpp` |
| Rendez-vous UDP et serveur `zephyr_rendezvous` (abus, cookies, signatures, port de sonde) | `src/rendezvous*.cpp`, `tests/test_rendezvous.cpp` |
| Relais (`connect_via_relay`, `relay_listen`) | `src/relay*.cpp`, `tests/test_relay.cpp` |
| Relais : coût mesuré (latence, débit, limites par défaut) | `zephyr_bench --filter relay`, PROTOCOL section 9 |
| Envois `Queued` : un message qui trouve le pair plein attend dans une file propre au pair au lieu d'être jeté | `tests/test_features.cpp` |
| Serveur STUN propre | `include/zephyr/stun_server.hpp`, `tests/test_stun_server.cpp` |
| IPv6, double pile, Happy Eyeballs (UDP et TCP) | `tests/test_ipv6.cpp` |
| Conditionneur réseau intégré, `zephyr_netem` | `src/conditioner.*`, `probe/netem.cpp` |
| Priorités et poids des canaux (voies) | `src/lanes.hpp`, `tests/test_lanes.cpp`, [LANES_AND_CLOCK.md](LANES_AND_CLOCK.md) |
| Synchronisation d'horloge entre pairs | `Node::sync_clock`, `tests/test_features.cpp` |
| Relais par un pair (`PeerRelay`) et choix de route par RTT (`RouteMonitor`, `choose_route`) | `include/zephyr/peer_relay.hpp`, `include/zephyr/extras/routing.hpp`, `tests/test_peer_relay.cpp`, `tests/test_routing.cpp` |
| API C stable et liaisons Python, C#, Rust | `src/c_api.cpp`, `bindings/` |
| Invitations signées et expirables, révocation | `include/zephyr/invitation.hpp`, `tests/test_invitation.cpp` |
| F9 : TOFU, épinglage au premier contact (`KnownPeers`, fichier « nom clé ») | `include/zephyr/known_peers.hpp`, `tests/test_node.cpp` |
| Migration de connexion, `probe_path`, avis de déplacement via le relais | `tests/test_migration.cpp`, `tests/test_path_probe.cpp` |
| Découverte LAN par diffusion | `include/zephyr/lan_discovery.hpp`, `tests/test_lan_discovery.cpp` |
| `zephyr/extras` : transfert de fichiers (reprise, contrôle de flux, hachage de bout en bout), envoi depuis la mémoire ou un flux généré (`send_buffer`, `send_stream`), budget de bande passante partagé entre les fichiers (`max_bytes_per_second`, avec `poll()`) | `include/zephyr/extras/transfer.hpp`, `tests/test_extras.cpp` |
| `zephyr/extras` : delta, interpolation, RPC, coroutines | `include/zephyr/extras/`, `tests/test_extras.cpp` |
| `zephyr/extras` : quantification (scalaires, positions, quaternions « smallest three »), empaquetage bit à bit | `include/zephyr/extras/quantize.hpp`, `tests/test_extras.cpp` |
| Hole punching manuel, perforation avec adresse locale, NAT keepalive | `probe/punch.hpp`, `tests/test_node.cpp` |
| Événements de pipeline : piles de trames, paquets multi-trames, empaquetage | `tests/test_core.cpp`, `tests/test_features.cpp` |
| Envois en file vers le thread réseau (`Queued`, `Auto`) | `tests/test_features.cpp` |
| Verrou global retiré du chemin d'envoi (`peers_mutex_`, statistiques atomiques) | `tests/test_features.cpp` |
| Minuterie haute résolution et événement de réveil sous Windows | `src/platform/net.cpp` |

Les éléments de performance faits (lecture par lots, pertes, acquittements, I/O hors du verrou) sont dans
[PROTOCOL.md](PROTOCOL.md) avec leurs mesures.

## Essayé et abandonné (ne pas refaire sans nouvelle mesure)

| Piste | Résultat | Où |
|---|---|---|
| Réutiliser le tampon de lot UDP (au lieu du pool) | Gain sous le bruit (< 2 %). Retiré : garder un tampon de 90 Ko par pair coûte trop quand les pairs sont calmes. Peut compter si le verrou du pool est contendu. | PROTOCOL |
| Lecture par `recvmmsg` (G0) | `recvfrom` ne pèse que 5,9 % des échantillons d'un flood. Le déficit de réception vient du tampon du noyau (`rmem_max`), pas des appels. À reconsidérer avec une vraie carte réseau. | PROTOCOL |
| Traiter la réception en fin de lot (G3 complet) | +0,5 µs (5 %) sur les allers-retours : `recvfrom` placé devant chaque callback. Retiré. | LANES, PROTOCOL |
| Un acquittement sur deux paquets | Non retenu : le délai de 250 µs et un acquittement tous les 16 suffisent. | PROTOCOL |
| Limite de 64 plages d'acquittement au lieu de 16 | Aucun gain mesurable, même au pire point (30 % de pertes, 50 % de réordonnancement). On garde 16. | PROTOCOL |
| Pacing (token bucket, F2) | Ne paie pas sur Windows : la minuterie (≈ 1 ms) ne permet pas d'étaler les paquets. Désactivé par défaut. | PROTOCOL |
| Mode d'envoi `Auto` par défaut (inline sous 1 Ko, file au-delà) | Ajoute un saut de thread à chaque gros message : régression pour qui n'a rien demandé. Le défaut reste `Inline`. | PROTOCOL |
| Mbed TLS AES-GCM comme accélération | Aussi rapide que Monocypher (2,2 ns/octet) : aucun intérêt. | PROTOCOL |
| BCrypt AES-GCM (Windows) | Coût fixe par appel, pas de gain pour les petits messages. | PROTOCOL |
| BCrypt ChaCha20-Poly1305 | Seulement 1,45× plus rapide que Monocypher. | PROTOCOL |
| Lot `seal_batch()` / `open_batch()` (A5) | Ne sort que quelques ns. Remplacé par des optimisations dans `aes_gcm.cpp`. | PROTOCOL |
| Rekey par message explicite ou bit de phase (style QUIC) | Demande une machine à états et laisse passer des paquets rejoués. Rejeté au profit de l'époque implicite. | PROTOCOL |
| Seuil d'échecs de déchiffrement bas (quelques centaines) | Un attaquant hors chemin couperait n'importe quelle session à bon marché. Les seuils de RFC 9001 sont retenus. | PROTOCOL |

## Critères de succès

Repris de la conception initiale. Les valeurs de la colonne « Référence » viennent de la comparaison d'avant les
optimisations de la version 2 ([COMPARISON.md](COMPARISON.md)) et ne sont pas re-mesurées.

| Métrique | Cible | Référence (avant) |
|---|---|---|
| Scène, 1 000 objets, p50 | < 100 µs | 272 µs |
| Coût d'envoi sur l'appelant, 1 000 objets | < 15 µs | 169 µs (18 µs en `Queued` mesuré depuis) |
| Fiable 40 B, débit | > 3,6 M msg/s | 208 K/s (1,72 M en flood `Queued` non fiable, 1,57 M fiable, depuis) |
| Gros transfert fiable, 64 KiB | > 475 MiB/s | 167 MiB/s |
| Fiable, 1 % de perte, p99 | < 1,7 ms | 4,3 ms (≈ 0,25 ms sur loopback depuis) |
| Scène, 100 objets, p50 | ≤ 41 µs | 53 µs |
| Non fiable, 5 % de perte, p99 | ≤ 90 µs | 111 µs |
| Connexion | ≤ 912 µs | 983 µs |

Règle : pour les lignes où ENet est le meilleur (il ne chiffre rien), une égalité dans le bruit compte comme atteint.

Méthode après chaque étape : tous les tests en Release, en Debug avec ASan et UBSan, et avec TSan ; `zephyr_bench --repeat 3`
contre l'étape précédente ; mesures sur machine calme, plusieurs passes entrelacées.

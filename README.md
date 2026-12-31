# Zephyr

Bibliothèque C++20 de communication pair-à-pair : canaux chiffrés et authentifiés par défaut, buffers bruts (`uint8_t`), copies minimales, TCP et UDP (fiable ou non), compression LZ4 optionnelle, STUN et perforation de NAT.

Aucune dépendance à installer : [Monocypher](https://monocypher.org) (X25519, EdDSA, ChaCha20-Poly1305, BLAKE2b) et [LZ4](https://github.com/lz4/lz4) sont embarqués dans `third_party/`. La boucle réseau repose directement sur `poll`/`WSAPoll`.

## Compiler

| Méthode | Commande |
|---|---|
| CMake (>= 3.22) | `cmake -S . -B build/cmake && cmake --build build/cmake --config Release` puis `ctest --test-dir build/cmake -C Release` |
| make (Linux, macOS, MinGW) | `make -j` · `make test` · `make BUILD=debug` · `make install PREFIX=/usr/local` |
| Visual Studio 2022 | `cmake -S . -B build/vs -G "Visual Studio 17 2022" -A x64` puis ouvrir `build/vs/Zephyr.sln`, ou `cmake --build build/vs --config Release` |

Les binaires atterrissent dans `build/cmake`, `build/make/<mode>/bin` ou `build/vs`. Les avertissements sont traités en erreurs (`-Wall -Wextra -Werror`, `/W4 /WX`).

Utilisation depuis un autre projet CMake :

```cmake
add_subdirectory(zephyr)            # ou find_package(Zephyr) après installation
target_link_libraries(app PRIVATE Zephyr::Zephyr)
```

## API

```cpp
#include <zephyr/zephyr.hpp>

zephyr::NodeConfig config{
    .port = 12345,
    .enable_compression = true,
    .security_level = zephyr::SecurityLevel::Standard,
};
zephyr::Node node(config);

node.on_peer_connected([](zephyr::PeerHandle peer) { /* pair authentifié */ });
node.on_message([](zephyr::PeerHandle peer, std::span<const uint8_t> data, zephyr::MessageInfo info) {
    /* `data` n'est valide que pendant l'appel */
});
node.start();

auto peer = node.connect("192.0.2.10:12345");
node.send_to(peer.value(), payload, zephyr::SendFlags::Compress | zephyr::SendFlags::LowLatency);
```

- `connect(endpoint, {.transport = Transport::Udp, .hole_punch = true, .expected_key = key})`
- `send_to(peer, data, flags, channel)` ; `send_to(peer, std::span<const std::span<const uint8_t>>{...}, ...)` pour un envoi *scatter-gather* : les morceaux sont copiés directement dans la trame chiffrée.
- `SendFlags` :
  - `Compress` : LZ4. La lib arrête d'essayer pendant un moment quand les données d'un pair ne se compressent pas.
  - `Reliable` : en UDP, livraison garantie et ordonnée **par canal** (une perte ne bloque que son canal) ; sans effet en TCP.
  - `Unordered` (avec `Reliable`) : garanti, livré dès réception, sans attendre les messages précédents.
  - `Sequenced` (UDP non fiable) : le récepteur ignore tout message plus ancien que le dernier livré sur le canal. C'est la bonne sémantique pour des positions.
  - `LowLatency` : écriture immédiate.
  - `Deferred` : le message est mis en file et l'appel système est fait par le thread réseau, ou par `flush()`. En UDP, le chiffrement est aussi laissé au thread réseau, et le paquet ouvert du pair le reste : les envois `Deferred` qui se suivent partagent leurs paquets. En TCP, le chiffrement est fait par l'appelant.
  - `Queued` : l'appelant ne fait que copier le message ; compression, en-têtes, chiffrement et appels système sont faits par le thread réseau, et `send_to` coûte environ un `memcpy`. Les erreurs qui dépendent du thread réseau (pair disparu) arrivent par `on_error` au lieu de la valeur de retour ; `WouldBlock` est renvoyé tout de suite quand `max_queued_bytes` est atteint. Un message qui trouve pleine la réserve du pair (fiable UDP, file TCP) n'est jamais jeté : il passe dans une file propre à ce pair, avec les messages suivants du même pair, et repart dès que la place revient (acks reçus). Tant que ce pair a des messages en attente, tout envoi vers lui, en file ou direct, répond `WouldBlock` ; les autres pairs ne sont pas retardés. L'ordre des envois d'un même thread est conservé, même mélangé avec des envois directs. Un envoi `Queued` ne prend pas le verrou interne : il n'attend jamais le thread réseau, même quand celui-ci est occupé (réception, callback d'authentification). `Inline` force l'envoi direct.
  - `NodeConfig::send_mode` choisit le défaut : `Inline` (défaut, latence minimale pour un message), `Queued`, ou `Auto` (direct sous `queue_threshold` octets, en file au-dessus). `NodeConfig::spin_before_sleep` fait sonder le thread réseau avant qu'il s'endorme (évite un réveil, mais occupe un cœur au repos ; 0 par défaut). Sous Linux, le réveil du thread réseau utilise un `eventfd`.
- `channel` (0 à 255) : canaux indépendants pour l'ordre (UDP fiable) et la séquence (UDP `Sequenced`).
- Voies (`NodeConfig::lanes`, désactivé par défaut) : `set_lane(canal, {.priority, .weight})` donne à un canal une priorité et un poids. Quand la fenêtre de congestion UDP est pleine, les morceaux fiables en attente repartent par priorité décroissante, puis au prorata des poids à priorité égale ; après `lane_starvation_limit` morceaux d'affilée devant une voie moins prioritaire en attente (16 par défaut, 0 = priorité stricte), un morceau de celle-ci part. L'ordre à l'intérieur d'un canal ne change pas ; sans congestion rien n'attend, donc rien ne change. Sans effet en TCP. Voir `docs/LANES_AND_CLOCK.md`.
- Horloge des pairs : `sync_clock(peer)` (ou `NodeConfig::clock_sync_interval`) échange des horodatages façon NTP ; `peer_clock(peer)` donne le décalage (horloge du pair moins `clock_now()`), le RTT et une borne d'erreur (RTT/2) à partir de l'échange au plus petit RTT parmi les 8 derniers. Exact si les deux sens ont le même délai, sinon faux de la moitié de l'écart. Voir `docs/LANES_AND_CLOCK.md`.
- Les messages UDP vont jusqu'à `NodeConfig::max_udp_message_size` (64 Kio par défaut). Au-delà d'un paquet, ils sont fragmentés et réassemblés ; en non fiable, un message dont un fragment manque est abandonné en entier. Plusieurs petits messages peuvent partager un paquet (voir « Paquets UDP »). Les paquets partent par groupes de 8, un appel système par suite de paquets de même taille quand le système le permet (USO sous Windows, `UDP_SEGMENT` sous Linux) : chaque groupe part dès qu'il est chiffré, et le récepteur commence à déchiffrer pendant que l'émetteur chiffre la suite.
- `flush()` envoie tout ce qui attend (TCP, envois `Deferred`). Par défaut en TCP, un message isolé part tout de suite, et une rafale est regroupée par la boucle réseau.
- `send_to` peut être appelé depuis plusieurs threads à la fois. Le verrou interne ne protège que l'état du protocole : le chiffrement, la compression et les appels système se font en dehors, si bien qu'un gros envoi ne bloque ni le thread réseau ni les autres émetteurs. En TCP, les messages de threads différents gardent chacun leur ordre.
- `Result<T>` / `Error` pour toutes les erreurs ; `send_to` renvoie `Error::WouldBlock` quand la file d'envoi dépasse `max_send_queue_bytes` (ou la file fiable UDP).
- Callbacks :
  - Par défaut, ils s'exécutent sur le thread réseau, **en dehors du verrou interne** : un callback lent ne bloque plus les `send_to` des autres threads. Ils peuvent appeler `send_to`, `connect`, `disconnect`.
  - Avec `NodeConfig::dispatch = DispatchMode::Manual`, ils ne s'exécutent que dans `node.poll()`, sur le thread qui l'appelle (par exemple en début de frame).
  - `on_authenticate` reste synchrone, appelé pendant le handshake.
- `stats()` donne les compteurs internes : datagrammes, appels système, envois groupés, acks, réémissions. Les compteurs sont atomiques et lus sans verrou : chacun est exact, mais l'ensemble n'est pas un instantané cohérent. `messages_queued` ne compte que les envois acceptés dans la file. `stats()`, `peers()`, `remote_endpoint()` et `peer_identity()` n'attendent pas le thread réseau.
- Relais (`include/zephyr/relay.hpp`) : quand la perforation échoue (NAT symétrique, CGNAT), `connect_via_relay(relay, clé_du_pair)` fait passer la session par un `RelayService` (`zephyr_rendezvous --relay-port`). Le handshake et tout le trafic restent de bout en bout : le relais ne transmet que du chiffré et ne garde aucun état de session. Les deux côtés appellent `connect_via_relay` en même temps ; `relay_listen(relay)` suffit à un nœud qui veut seulement être joignable ; `is_relayed(peer)` dit quelles sessions passent par le relais. Voir `docs/PROTOCOL.md` (section 9).
- `zephyr::StunService` (`include/zephyr/stun_server.hpp`, `zephyr_rendezvous --stun-port`) : un serveur STUN minimal (requêtes Binding), pour ne pas dépendre d'un serveur tiers.
- Invitations signées et expirantes (`include/zephyr/invitation.hpp`, `Invitation::issue`) : un serveur central (login, matchmaking) signe « cette clé peut utiliser le service jusqu'à telle heure, dans telle salle, pour rencontrer telle clé ». Le serveur de rendez-vous qui reçoit `RendezvousConfig::trusted_issuers` (`zephyr_rendezvous --trust-issuer HEX`) refuse toute inscription sans invitation valide (signée par un émetteur de confiance, émise pour la clé qui s'inscrit, non expirée, non révoquée : `revoke_invitation(id)`, `revoke_holder(clé)`), et une invitation qui nomme un `audience` ne laisse rencontrer que cette clé. L'invitation est liée à la clé de son titulaire (l'inscription est signée par celle-ci) : volée, elle ne sert à personne d'autre. Côté nœud : `RendezvousOptions::invitation`, erreurs `Error::InvitationRejected` et `Error::PeerNotAllowed`. L'outil `zephyr_invite` (`keygen`, `issue`, `pubkey`, `inspect`) fabrique les clés d'émetteur et les invitations ; les sondes les prennent par `--invitation HEX`.
- API C stable (`include/zephyr/zephyr_c.h`, bibliothèque partagée `zephyr_c`) et liaisons Python (ctypes), C# / Unity (P/Invoke) et Rust, testées sur la boucle locale : `bindings/README.md`. Les structures commencent par leur taille, les codes ne changent jamais, rien ne lève d'exception ni ne rappelle l'appelant (les événements se lisent par `zephyr_node_poll_event`).
- Qualité : les analyseurs (en-tête, trames, poignée de main, rendezvous, relais, STUN, invitations, adresses) sont fuzzés à chaque build (`tests/test_fuzz.cpp`) et avec libFuzzer sous clang (`fuzz/`), voir `docs/FUZZING.md` ; l'intégration continue est dans `.github/workflows/ci.yml`.
- Découverte du MTU du chemin (UDP, `NodeConfig::mtu_discovery`, activée par défaut) : une session part de datagrammes de 1200 octets, que tout chemin porte (IPv6 compris), puis essaie des tailles plus grandes avec des paquets de sondage scellés que le pair acquitte, en commençant par la plus grande permise (`max_datagram`, 1472 sur Ethernet IPv4, 1452 en IPv6) puis par dichotomie jusqu'à 8 octets près, deux essais par taille. Les sockets interdisent la fragmentation IP, pour qu'un datagramme trop gros soit perdu au lieu d'arriver en morceaux. La taille ne fait que croître (`PeerStats::path_mtu`). Le défi de migration est rempli à cette taille : une session ne passe pas sur un chemin qui ne porte pas ses datagrammes. Une session relayée garde 1400. Désactivée : 1400 comme avant.
- Découverte sur le réseau local (`LanDiscovery`, `include/zephyr/lan_discovery.hpp`) : chaque nœud annonce sa clé publique, son port et un nom par broadcast UDP (port 41999 par défaut), écoute les annonces des autres et tient la liste de ceux entendus depuis moins de `peer_ttl` ; un nœud qui démarre envoie aussi une requête, les autres lui répondent à lui seul. Une annonce n'est qu'un indice non signé : on se connecte avec `ConnectOptions::expected_key` à la clé annoncée, donc une fausse annonce fait échouer la connexion mais n'ouvre jamais une session avec un autre. IPv4 seulement, le broadcast ne traverse pas les routeurs. `zephyr_probe_server --lan` annonce, `zephyr_probe --lan` trouve le serveur sans adresse.
- Migration de connexion (`NodeConfig::allow_migration`, activé par défaut, UDP) : quand un paquet authentifié d'une session établie arrive d'une adresse nouvelle (le pair est passé du Wi-Fi à la 4G, son NAT a changé de port), le nœud lance un défi (`PathChallenge`) vers cette adresse et, dès que la réponse en revient, y envoie la session (`on_peer_migrated(peer, avant, après)`, `NodeStats::migrations`). Une session sans protection (`Security::unprotected()`) ne suit pas son pair d'elle-même, n'importe quel paquet y étant lisible : seul `probe_path` la déplace. Un paquet rejoué ou forgé ne déplace rien, rien n'est envoyé à la nouvelle adresse avant sa preuve, et les essais de déchiffrement pour adresse inconnue sont limités (`migration_attempts_per_second`). Un pair d'une version plus ancienne ferme la session sur le défi (type de paquet inconnu). Quand les deux pairs changent d'adresse en même temps, aucun ne voit l'autre bouger : l'application apprend les nouvelles adresses (nouvelle rencontre par le serveur de rendez-vous) et appelle `Node::probe_path(peer, adresse)`. Une session relayée suit son nœud : le relais répond `Unregistered` à une adresse qu'il ne connaît plus et le client du relais se réinscrit aussitôt.
- Reprise de session (`NodeConfig::session_resumption`, désactivée par défaut, des deux côtés) : après une première connexion, les suivantes vers la même adresse s'établissent en un aller-retour au lieu de deux, avec un ticket à usage unique et un nouvel échange de clés. Sans donnée 0-RTT. Voir `docs/PROTOCOL.md` (section 1).
- `discover_public_endpoint(stun_server)` donne l'adresse publique vue par un serveur STUN (sur le même socket UDP que les sessions).

### Réseau maillé et limites de connexion

Deux limites, indépendantes, au choix de l'application (0 : pas de limite) :

- `NodeConfig::max_peers` : nombre de sessions directes d'un nœud, c'est-à-dire de nœuds différents reliés à lui. Au-delà, `connect` renvoie `Error::TooManyPeers`, et un nœud qui appelle reçoit la même erreur dans `on_error`.
- `MeshConfig::max_members` : nombre de membres du réseau entier. Quand il est plein, tout membre refuse un nouveau venu, même avec une clé valide (`Error::NetworkFull`).

`Mesh` (`include/zephyr/mesh.hpp`) relie des nœuds en un réseau sans serveur ni chef. Deux membres sans session directe se parlent quand même : la session passe par les autres, chiffrée de bout en bout, sur le chemin le plus court, et ne compte pas dans `max_peers`.

```cpp
NodeConfig config;
config.max_peers = 3;                 // 3 connexions directes par PC
config.pre_shared_key = code;         // qui peut entrer : clé partagée, trusted_peers ou on_authenticate
Node node(config);
Mesh mesh(node, {.name = "jeu", .max_members = 5});   // 5 PC en tout, avant node.start()
mesh.on_message([](const PublicKey& de, std::span<const std::uint8_t> data, MessageInfo) { /* ... */ });
mesh.on_refused([](const Endpoint&, Error e) { /* NetworkFull, TooManyPeers... */ });
node.start();
mesh.join("192.168.1.20:7000");       // n'importe quel membre qui a encore une place
mesh.send(cle_de_b, data);            // direct, ou à travers le réseau
```

À savoir : `max_members` lie les nœuds qui exécutent ce code, ce n'est pas une protection contre un membre malveillant. Un membre qui disparaît sans `leave()` garde sa place jusqu'à `member_timeout` (35 s). Un réseau coupé en deux compte chaque moitié à part. Un message vers un membre non relié est limité à 60 000 octets. `Mesh` n'est pas encore exposé dans l'API C ; `max_peers` l'est. Détails : `docs/PROTOCOL.md`, section 9.

### Sécurité

Chaque nœud a une identité Ed25519 (`NodeConfig::identity`, sinon générée à chaque démarrage). Le handshake échange des clés X25519 éphémères signées par les identités (transcript complet signé), dérive deux clés directionnelles via BLAKE2b, puis tout le trafic passe en AEAD (nonce de 96 bits construit à partir du compteur de paquets) avec l'en-tête comme donnée associée. La suite est négociée : l'initiateur offre un masque de suites, le répondeur choisit la plus forte en commun, et offre et choix sont signés et mêlés aux clés (pas de downgrade possible). AES-256-GCM (AES-NI + PCLMULQDQ, détectés à l'exécution, jamais émulés en logiciel) est utilisé quand les deux côtés ont l'AES matériel, sinon ChaCha20-Poly1305. `NodeConfig::enable_aes_gcm = false` force ChaCha20-Poly1305. L'AES matériel est aussi utilisé sur ARM64 (Linux, macOS, Windows), un chemin AVX-512 se compile avec `-DZEPHYR_AVX512=ON`, et `NodeConfig::enable_aegis = true` des deux côtés choisit AEGIS-128L (encore un draft CFRG). Compteurs stricts sur TCP, fenêtre anti-rejeu de 512 paquets sur UDP.

Protocole 9 (incompatible avec les versions précédentes) : les identités voyagent scellées et sont liées à la session, donc personne au milieu ne peut faire passer la session d'un pair pour la sienne. Sous charge (`NodeConfig::handshake_cookie_threshold`), une adresse UDP inconnue doit d'abord prouver qu'elle reçoit, et une même source ne garde qu'un nombre borné de poignées de main en cours. Les inscriptions au rendez-vous et au relais sont signées pour l'adresse du serveur : lance `zephyr_rendezvous` avec `--public HÔTE` pour refuser celles faites pour un autre.

Rekeying : l'espace des numéros de séquence de chaque sens est découpé en époques de 2^22 unités (une trame compte `1 + longueur / 64 Kio` unités), et chaque époque a sa propre clé, dérivée de la précédente par un cliquet à sens unique (`K(e+1) = BLAKE2b(clé = K(e), "zephyr/ku" ‖ e+1 ‖ suite)`). L'époque d'un paquet se déduit de son numéro de séquence, déjà authentifié : aucun message de mise à jour n'existe, donc rien à perdre, à rejouer ou à falsifier. Une clé protège au plus ~2^22 paquets et ~2^38 octets, sous les limites d'AES-GCM (RFC 9001). Le récepteur UDP garde la clé de l'époque précédente tant que la fenêtre anti-rejeu peut encore accepter un de ses paquets (paquets en retard), puis l'efface ; il ne passe à l'époque suivante que sur un paquet authentifié. `NodeStats::key_updates` compte les changements de clé d'envoi.

#### Choisir la protection, connexion par connexion

Par défaut tout est chiffré et authentifié. Chaque connexion peut demander moins, ou plus de contrôle, avec la forme `Security::...` (elle produit des `ConnectOptions`) :

```cpp
node.connect("hote:7000");                                              // chiffré, par défaut
node.connect("hote:7000", Security::unprotected());                     // octets en clair, rien n'est vérifié
node.connect("hote:7000", Security::authenticated().udp());             // lisible, mais toute modification est détectée (MAC)
node.connect("hote:7000", Security::shared_key(cle).tcp());             // clé partagée 32 octets, mêlée aux clés de session
node.connect("hote:7000", Security::encrypted()
                              .key_per_message()                        // une clé par message : en casser une n'expose que ce message
                              .rotate_every(1000)                       // nouvelle clé toutes les 1000 paquets (UDP : 512 minimum)
                              .rotate_every(10min)                      // ou toutes les 10 minutes, au premier qui arrive
                              .fresh_keys_every(1h));                   // nouvel échange Diffie-Hellman toutes les heures
```

- `NodeConfig::allow_authenticated_only` et `allow_unprotected` (désactivés par défaut) autorisent ce nœud à demander ou à accepter ces niveaux ; `SecurityLevel::Strict` les refuse toujours. Un pair qui exige un niveau que l'autre refuse est rejeté (`Error::HandshakeFailed`), jamais rabattu sur le chiffrement : l'offre est signée dans la poignée de main. Les identités sont authentifiées dans les trois niveaux, et `peer_stats(peer).protection` donne le niveau obtenu.
- `NodeConfig::pre_shared_key` (ou `shared_key(...)` par connexion) : les deux côtés doivent en avoir une, ou aucun. Elle entre dans la dérivation des clés et dans les signatures de la poignée de main : une clé différente échoue avant tout établissement.
- `key_per_message()` : le paquet de séquence *n* est scellé avec `MK(n) = BLAKE2b(clé d'époque, "zephyr/mk" ‖ n)`. Marche en TCP et en UDP, avec pertes et désordre. Surcoût mesuré : environ 15 % de débit TCP.
- `rotate_every(paquets)` fixe la durée de vie d'une clé d'époque (arrondie à une puissance de 2 ; en TCP jusqu'à 1 : une nouvelle clé à chaque paquet, l'ancienne est effacée) ; `rotate_every(durée)` / `NodeConfig::rekey_interval` change la clé d'envoi après ce délai. L'autre côté suit sans réglage.
- `node.rekey(peer)` (depuis l'un ou l'autre bout) ou `fresh_keys_every(10min)` : nouvel échange Diffie-Hellman signé **en cours de session**, sans coupure ni perte de message. Une clé volée (même toutes les clés de la session, à un instant donné) n'ouvre rien de ce qui est envoyé ensuite, et rien d'envoyé avant ne se lit avec les clés d'après : les nouvelles clés dépendent de secrets éphémères qui n'ont jamais circulé. Marche en TCP et en UDP (pertes, désordre), avec ou sans clé par message. `NodeStats::key_exchanges`, `peer_stats(peer).key_exchanges`.
- Mesure du coût par niveau, détails et limites : `docs/PROTOCOL.md` section 6.

Les paquets qui échouent à l'authentification sont comptés (`NodeStats::decryption_failures`). Une session TCP est fermée au premier (`Error::DecryptionFailed`) ; une session UDP l'est au-delà de la limite d'intégrité de sa suite (RFC 9001 : 2^52 pour AES-GCM, 2^36 pour ChaCha20-Poly1305), pas avant, pour qu'un tiers qui usurpe l'adresse du pair ne puisse pas couper la session avec quelques paquets forgés. Une session qui atteindrait 2^62 unités de séquence est fermée plutôt que de reboucler.

- `SecurityLevel::Standard` : accepte tout pair authentifié cryptographiquement.
- `SecurityLevel::Strict` : n'accepte que `trusted_peers`, ou ce que valide `on_authenticate`. Sans liste ni callback, tout est refusé.
- `ConnectOptions::expected_key` épingle la clé attendue d'un serveur, quel que soit le niveau.
- Épinglage au premier contact (TOFU, `include/zephyr/known_peers.hpp`), à la manière de `known_hosts` de SSH : `KnownPeers` associe un nom choisi par l'application (« eu1.example.com:7777 », un pseudo) à la clé qui a répondu la première fois. `connect_options(nom)` remplit `expected_key` quand le nom est connu, `pin(nom, clé)` dans `on_peer_connected` épingle la clé d'un nom nouveau. Une clé qui change n'est jamais remplacée d'elle-même (`pin` répond `Mismatch`, la poignée de main échoue en `Error::UntrustedPeer`) : seuls `replace()` et `forget()` modifient une épingle. Fichier texte « nom clé_hex », écrit par renommage atomique ; une ligne mal formée fait refuser tout le fichier. Le premier contact ne vaut que ce que vaut son chemin : quand la clé peut être donnée autrement (invitation, rendez-vous, QR code), la préférer.

### Format de trame

Version 9 du protocole, incompatible avec les versions précédentes (la version 3 a ajouté la négociation de suite, la version 4 le rekeying par époques et les unités de séquence des grandes trames TCP, la version 5 les paquets UDP à plusieurs trames, la version 6 la découverte du MTU, la version 7 les niveaux de protection, la clé partagée et la politique de clés dans la poignée de main, la version 9 les identités scellées, les cookies d'adresse et les inscriptions au rendez-vous liées à leur serveur). L'en-tête ne change pas de forme.

`magic(2) version(1) kind(1) flags(1) canal(1) longueur(4) séquence(8)` + corps chiffré + tag AEAD (16).

En TCP, une trame `Data` porte un message (drapeau `Compressed` seul). En UDP, la séquence de l'en-tête est le **numéro de paquet** : unique, croissant, c'est aussi le nonce, l'entrée de la fenêtre anti-rejeu et ce qui fixe l'époque de clé. Le corps d'un paquet `Data` (ou `Ack`) est une suite de trames, lues dans l'ordre (`include/zephyr/pipeline/frames.hpp`) :

- `ACK` : `0x40`, plus grand paquet acquitté, délai d'ack en µs, nombre de plages supplémentaires, première plage, puis `(écart, plage)` par plage (codage de QUIC, RFC 9000 §19.3), 16 plages au plus. Entiers en varint QUIC.
- `MESSAGE` : `0x80 | drapeaux` (`Reliable`, `Unordered`, `Sequenced`, `Compressed`, `Fragment`, `ToEnd`), canal (u8), `[id u32]` si fiable, séquencé ou fragment (compteur du canal en fiable, numéro de message sinon), `[index u16, nombre u16, décalage u32]` si fragment, `[longueur (varint)]`, données. Avec `ToEnd`, pas de longueur : les données vont jusqu'à la fin du paquet (utilisé pour un message qui remplit seul un paquet, sinon fragmenté pour 2 octets).

Les drapeaux de l'en-tête UDP résument le paquet, sous l'authentification : `Reliable` s'il porte des trames fiables (il appelle un ack), `AckIncluded` s'il porte une trame `ACK` ; le canal de l'en-tête vaut 0. Un message compressé vaut `[taille d'origine u32]` suivi des données LZ4. Un paquet mal formé est ignoré en entier, avant qu'aucune trame ne serve ni que son numéro ne soit acquitté.

Paquets UDP (phase 2 du plan d'optimisation) :

- Un paquet porte plusieurs trames : messages fiables ou non, de canaux différents, fragments, ack. Chaque pair a au plus un paquet ouvert ; il se ferme quand il est plein, à la fin de `send_to` (latence inchangée pour un message isolé), à la fin d'un groupe d'envois `Queued` traités par le thread réseau (jusqu'à 64), ou par la boucle réseau et `flush()` pour les envois `Deferred` (pendant un flot d'envois `Deferred`, la boucle peut garder ouvert un paquet à moitié vide au plus 50 µs de plus ; le premier envoi après un moment calme part au passage suivant de la boucle). Un ack dû s'ajoute au paquet s'il y a la place. `NodeStats::messages_packed` compte les messages qui ont partagé un paquet avec un message précédent.
- Un message qui ne tient pas dans un paquet commence dans la place restante du paquet ouvert (au moins 256 octets), puis remplit des paquets entiers : ses fragments partagent les paquets avec les petits messages.

Fiabilité UDP :

- Par numéro de paquet : chaque paquet qui porte des trames fiables est suivi jusqu'à son ack. Un paquet perdu n'est jamais renvoyé tel quel : ses trames fiables (gardées en clair, une copie par message) sont remises en file et repartent dans de nouveaux paquets, avec de nouveaux numéros et donc la clé de l'époque courante. Le récepteur élimine les doublons par message (compteur du canal, plus l'index du fragment) : exactement une fois, dans l'ordre du canal en mode ordonné.
- Les acks portent des plages de numéros de paquets, tous paquets confondus (un paquet non fiable perdu ne fait qu'un trou). Avant d'oublier sa plus vieille plage, le récepteur l'envoie.
- Détection de perte à la QUIC (RFC 9002), sur l'ordre d'émission : un paquet est perdu quand 3 paquets fiables envoyés après lui sont acquittés, ou quand l'un d'eux l'est et qu'il est plus vieux que 9/8 du RTT (une minuterie de perte le déclare sans attendre l'ack suivant). Chaque émission a son propre numéro, donc un ack désigne sans ambiguïté l'émission arrivée, et l'échantillon de RTT est toujours exact.
- Sondes : si rien ne revient après le dernier envoi, une sonde de queue (`NodeStats::tail_probes`) renvoie les trames du dernier paquet après 2·srtt + délai d'ack + 100 µs ; ensuite, délai de sonde (PTO) = srtt + max(4·rttvar, 1 ms) + délai d'ack, doublé à chaque expiration (plafond 2 s), et chaque sonde renvoie aussi les trames du paquet envoyé le plus tôt. Plancher du PTO : `reliable_min_rto`, 1 ms par défaut. Une session dont un message reste sans ack plus de `idle_timeout` est fermée (`Error::Timeout`).
- Contrôle de congestion (`NodeConfig::congestion_control`, actif par défaut) : le nombre de paquets fiables en vol est limité par une fenêtre qui suit le chemin. Démarrage lent (32 paquets au départ, doublée à chaque aller-retour), qui s'arrête à la première perte, à une hausse du délai (HyStart) ou à un seuil, puis CUBIC (RFC 9438). Une perte ne réduit la fenêtre (×0,7, une fois par aller-retour) que si l'aller-retour a grossi au-dessus de son minimum (une file se remplit) ou si plus de 2 % des paquets récents sont perdus : une perte isolée sur un chemin dégagé (Wi-Fi, mobile) est réparée sans la couper. Les réémissions sont soumises à la fenêtre, sauf deux paquets de sonde par expiration ; trois sondes sans réponse ramènent la fenêtre à 4 paquets. La fenêtre ne grandit que si l'émetteur la remplit, et plafonne à 2 048 paquets (~2,9 Mo). Désactivée, la fenêtre est fixe à 256 paquets, ce qui limite le débit à 256 paquets par aller-retour. Les messages non fiables n'y sont pas soumis. `NodeStats::congestion_events` compte les réductions. `NodeConfig::pacing` (désactivé par défaut) étale les paquets sur l'aller-retour ; les mesures ne montrent pas de gain, voir `docs/PROTOCOL.md` (section 5). `peer_stats(peer)` expose l'état du chemin d'un pair UDP : RTT lissé, minimal et dernier, variation, taux de perte récent, fenêtre, paquets en vol, débit livré estimé (octets/s) ; à zéro en TCP. Il prend le verrou du nœud et peut donc attendre le thread réseau. L'émetteur garde au plus 65 536 morceaux fiables et 16 Mio de messages fiables par pair (en attente, en vol, ou acquittés derrière un plus ancien) ; au-delà, `send_to` renvoie `WouldBlock`. Contre-pression du système : quand le tampon d'envoi du socket est plein, le datagramme n'est pas envoyé (un message non fiable est perdu, un message fiable est réémis) ; `NodeStats::send_refused` et `PeerStats::send_refused` les comptent, et `on_error` reçoit `Error::WouldBlock` au plus une fois par 250 ms. `set_send_refusal_simulation(p)` permet de le tester sur loopback.
- Acks différés (250 µs ou tous les 16 paquets), immédiats en cas de trou ou de doublon mais regroupés : un seul ack par lot de datagrammes reçus (ou avant de livrer des messages), et joints aux données quand c'est possible.
- Les minuteries de la boucle suivent la prochaine échéance réelle, en O(1) par pair (fenêtre en anneau, pas de parcours des paquets en vol). Un envoi fiable depuis un thread applicatif avance le réveil de la boucle si elle dort plus longtemps (timerfd sous Linux, réveil ordinaire ailleurs). Les timers ont une précision de la microseconde sous Linux (`ppoll`, marge du timer du thread réseau réduite à 1 µs) et de la milliseconde sous Windows (`WSAPoll`), où la lib passe la résolution du timer à 1 ms pendant qu'elle tourne (`high_resolution_timers`).

### Extras (en-têtes seuls)

`#include <zephyr/extras/...>`, `rpc.hpp` et `coro.hpp` s'appuient sur `Node` ; la synchronisation d'horloge est dans `Node::sync_clock` :

- `delta.hpp` : compression par delta de snapshots contre une base acquittée (`SnapshotEncoder`, `SnapshotDecoder`).
- `interpolation.hpp` : `SnapshotBuffer<T>` pour interpoler et extrapoler des états, `nlerp` et `slerp` pour les quaternions.
- `quantize.hpp` : quantification sur un nombre de bits choisi (`quantize`, `dequantize`, `bits_for` pour une précision donnée), positions (`quantize_vec3`), quaternions « smallest three » (`quantize_quat`, 2 + 3 × bits bits, 32 par défaut), et `BitWriter` / `BitReader` pour empaqueter les valeurs bit à bit. Les valeurs hors bornes et NaN sont bornées ; un quaternion forgé se décode toujours en rotation unitaire.
- `rpc.hpp` : requête/réponse avec identifiants et délais (`Rpc`).
- `coro.hpp` : `co_await inbox.receive()`, `co_await connector.connect(...)` et `Task<T>` (C++20).

## Exemples

```
zephyr_chat --port 9000 --name alice
zephyr_chat --port 9001 --name bob --connect 127.0.0.1:9000     # --udp pour UDP + hole punching

zephyr_filetransfer recv 9100 ./reçus
zephyr_filetransfer send 127.0.0.1:9100 gros_fichier.bin [--compress]
```

## Sanitizers et fuzzing

Tout se lance en local, sur la loopback. Les tests ne parlent jamais à une autre machine.

```
# ASan + UBSan (build séparé dans build/make/asan)
make tests BUILD=asan CXXFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
    CFLAGS="-fsanitize=address,undefined -g -O1" SYSLIBS="-pthread -fsanitize=address,undefined"
build/make/asan/bin/zephyr_tests

# TSan : même commande avec thread, BUILD=tsan, et setarch -R pour désactiver la randomisation des adresses
# Fuzzing : les tests le font à chaque build ; un tirage plus long :
ZEPHYR_FUZZ_ITERATIONS=250000 ZEPHYR_FUZZ_SEED=11 build/make/release/bin/zephyr_tests fuzz_every
# libFuzzer (clang) : cmake -DZEPHYR_BUILD_FUZZERS=ON, voir docs/FUZZING.md
```

## Benchmark

```
zephyr_bench [--quick] [--repeat N] [--csv FILE] [--ccd N|none]
             [--filter micro|connect|rtt|throughput|recv|repair|peers|scene|scene-loss|scene-duplex]
zephyr_bench --compare bench/results/before.csv bench/results/after.csv
```

`--repeat N` garde la médiane de N passages pour chaque mesure.

`--ccd N` (0 par défaut) épingle tout le processus sur un seul CCD, c'est-à-dire un domaine de cache L3. Sur un processeur à plusieurs CCD, comme le 7900X3D, l'écart entre deux passages atteint sinon ±30 %. Le CCD utilisé est affiché et noté dans le CSV (`meta,affinity,ccd`). `zephyr_compare` accepte la même option. `--ccd none` désactive l'épinglage.

`bench/compare/` compare Zephyr à ENet, QUIC (msquic), WebRTC (libdatachannel) et TCP + TLS 1.3 (Mbed TLS) sur les mêmes scénarios. Ses dépendances sont téléchargées par CMake, et il ne tourne que sous Windows pour l'instant. Méthode et résultats : `docs/COMPARISON.md`.

Mesure les primitives (AEAD, LZ4, handshake), l'établissement de connexion, l'aller-retour (comparé aux sockets bruts), le débit, et la synchronisation d'une scène 3D (N objets × FPS, sous perte, bidirectionnelle). La référence est dans `bench/results/baseline.*`, conventions de mesure dans `docs/PROTOCOL.md` (section 13). `tests/test_scenario.cpp` illustre l'architecture cible : serveur de rendez-vous, puis échange direct entre pairs.

## Test réel entre deux machines

```
zephyr_probe_server --port 9000 --name machine-distante          # sur la machine distante
zephyr_probe 192.168.1.42:9000                                   # en local, 35 vérifications
```

`make probe` construit les deux binaires (`build/make/release/bin/`), ou `-DZEPHYR_BUILD_PROBES=ON` avec CMake. Sous
Windows, CMake (MSVC) ou `make OS=Windows_NT probe` produisent les mêmes binaires en `.exe`, autonomes (seules les DLL
système sont nécessaires). Le serveur écoute en TCP et en UDP sur le même port et journalise chaque étape ; le testeur
se connecte, mesure la latence (p50/p90/p99), vérifie l'intégrité octet pour octet de 32 o à 4 Mio, mesure le débit
montant et descendant, contrôle la compression LZ4, puis teste la fiabilité UDP sous perte simulée. Il termine par
`PASS`/`FAIL`, un code de sortie `0`/`1`, et peut écrire un rapport `--json` ou `--csv`.

```
zephyr_probe HOST:PORT [--tcp|--udp|--both] [--quick] [--duration MS] [--rtt N] [--loss PCT]
                       [--no-reverse] [--queued] [--expect-key HEX] [--seed HEX] [--json FILE] [--csv FILE]
```

Sans redirection de port ni serveur, `zephyr_probe_server --punch` et `zephyr_probe --punch` perforent les NAT : chaque
côté affiche son adresse publique (STUN) sur une ligne, les deux personnes se les échangent, et les deux machines se
connectent en même temps (UDP seulement, échoue derrière un NAT symétrique ou CGNAT).

Guide complet (déploiement, pare-feu et NAT, hole punching manuel, options, lecture des colonnes, sécurité,
dépannage) : `docs/TEST_REEL.md`. Ce qui reste à faire : `docs/ROADMAP.md`.

## Limites actuelles

- IPv6 : `NodeConfig::enable_ipv6` (désactivé par défaut). Les sockets TCP et UDP deviennent double pile : `bind_address` `0.0.0.0` (le défaut) veut alors dire `::`, un pair IPv4 apparaît comme un `Endpoint` IPv4 (jamais `::ffff:a.b.c.d`). Les adresses IPv6 s'écrivent `[adresse]:port`. `connect("nom:port")` essaie toutes les adresses d'un nom, IPv6 d'abord : en UDP toutes à la fois (la première poignée de main qui aboutit gagne, `connect_candidates`), en TCP à la suite. Rendez-vous, relais et STUN prennent des adresses IPv6 (format de fil avec un octet de famille). Les sondes ont `--ipv6`. Pas encore d'adresse locale IPv6 dans le hole punching manuel de bout en bout sur un vrai réseau : à essayer, voir `docs/TEST_REEL.md`.
- UDP : messages limités à 64 fragments pleins (~84 Kio). Paquets jusqu'à la MTU du chemin (1 472 octets sur Ethernet IPv4, 1 400 pour un relais) : la découverte est activée par défaut (`NodeConfig::mtu_discovery`). Contrôle de congestion sans pacing par défaut : une montée en charge envoie des rafales (voir `docs/PROTOCOL.md`, section 5), et sur une file d'attente très courte le débit fiable reste sous celui de la fenêtre fixe. QUIC n'est pas implémenté. Le relais ne transporte que de l'UDP et plafonne le débit par IP (5 000 datagrammes/s par défaut).
- Le hole punching suppose que les deux pairs connaissent leurs adresses publiques respectives (via STUN puis un canal de signalisation à fournir par l'application) et appellent `connect` en même temps.
- L'API de `Node` est à base de callbacks ; l'adaptation coroutines est à part, dans `zephyr/extras/coro.hpp`.

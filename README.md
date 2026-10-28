# Zephyr

Bibliothèque C++20 de communication pair-à-pair : canaux chiffrés et authentifiés par défaut, buffers bruts (`uint8_t`), copies minimales, TCP et UDP (fiable ou non), compression LZ4 optionnelle, STUN et perforation de NAT.

Aucune dépendance à installer : [Monocypher](https://monocypher.org) (X25519, EdDSA, ChaCha20-Poly1305, BLAKE2b) et [LZ4](https://github.com/lz4/lz4) sont embarqués dans `third_party/`. La boucle réseau repose directement sur `poll`/`WSAPoll`.

## Compiler

| Méthode | Commande |
|---|---|
| CMake (>= 3.22) | `cmake -S . -B build/cmake && cmake --build build/cmake --config Release` puis `ctest --test-dir build/cmake -C Release` |
| make (Linux, macOS, MinGW) | `make -j` · `make test` · `make BUILD=debug` · `make install PREFIX=/usr/local` |
| Visual Studio 2022 | ouvrir `Zephyr.sln` (x64, Debug/Release), ou `msbuild Zephyr.sln -p:Configuration=Release -p:Platform=x64` |

Les binaires atterrissent dans `build/cmake`, `build/make/<mode>/bin` ou `build/vs/x64/<config>/bin`. Les avertissements sont traités en erreurs (`-Wall -Wextra -Werror`, `/W4 /WX`).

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
  - `Deferred` : le message est mis en file et l'appel système est fait par le thread réseau, ou par `flush()`. En UDP, le chiffrement est aussi laissé au thread réseau ; en TCP, il est fait par l'appelant.
  - `Queued` : l'appelant ne fait que copier le message ; compression, en-têtes, chiffrement et appels système sont faits par le thread réseau, et `send_to` coûte environ un `memcpy`. Les erreurs qui dépendent du thread réseau (pair disparu, file UDP pleine) arrivent par `on_error` au lieu de la valeur de retour ; `WouldBlock` est renvoyé tout de suite quand `max_queued_bytes` est atteint. L'ordre des envois d'un même thread est conservé, même mélangé avec des envois directs. Un envoi `Queued` ne prend pas le verrou interne : il n'attend jamais le thread réseau, même quand celui-ci est occupé (réception, callback d'authentification). `Inline` force l'envoi direct.
  - `NodeConfig::send_mode` choisit le défaut : `Inline` (défaut, latence minimale pour un message), `Queued`, ou `Auto` (direct sous `queue_threshold` octets, en file au-dessus). `NodeConfig::spin_before_sleep` fait sonder le thread réseau avant qu'il s'endorme (évite un réveil, mais occupe un cœur au repos ; 0 par défaut). Sous Linux, le réveil du thread réseau utilise un `eventfd`.
- `channel` (0 à 255) : canaux indépendants pour l'ordre (UDP fiable) et la séquence (UDP `Sequenced`).
- Les messages UDP vont jusqu'à `NodeConfig::max_udp_message_size` (64 Kio par défaut). Au-delà d'un datagramme, ils sont fragmentés et réassemblés ; en non fiable, un message dont un fragment manque est abandonné en entier. Les fragments partent par groupes de 8, un appel système par groupe quand le système le permet (USO sous Windows, `UDP_SEGMENT` sous Linux) : chaque groupe part dès qu'il est chiffré, et le récepteur commence à déchiffrer pendant que l'émetteur chiffre la suite.
- `flush()` envoie tout ce qui attend (TCP, envois `Deferred`). Par défaut en TCP, un message isolé part tout de suite, et une rafale est regroupée par la boucle réseau.
- `send_to` peut être appelé depuis plusieurs threads à la fois. Le verrou interne ne protège que l'état du protocole : le chiffrement, la compression et les appels système se font en dehors, si bien qu'un gros envoi ne bloque ni le thread réseau ni les autres émetteurs. En TCP, les messages de threads différents gardent chacun leur ordre.
- `Result<T>` / `Error` pour toutes les erreurs ; `send_to` renvoie `Error::WouldBlock` quand la file d'envoi dépasse `max_send_queue_bytes` (ou la file fiable UDP).
- Callbacks :
  - Par défaut, ils s'exécutent sur le thread réseau, **en dehors du verrou interne** : un callback lent ne bloque plus les `send_to` des autres threads. Ils peuvent appeler `send_to`, `connect`, `disconnect`.
  - Avec `NodeConfig::dispatch = DispatchMode::Manual`, ils ne s'exécutent que dans `node.poll()`, sur le thread qui l'appelle (par exemple en début de frame).
  - `on_authenticate` reste synchrone, appelé pendant le handshake.
- `stats()` donne les compteurs internes : datagrammes, appels système, envois groupés, acks, réémissions. Les compteurs sont atomiques et lus sans verrou : chacun est exact, mais l'ensemble n'est pas un instantané cohérent. `messages_queued` ne compte que les envois acceptés dans la file. `stats()`, `peers()`, `remote_endpoint()` et `peer_identity()` n'attendent pas le thread réseau.
- `discover_public_endpoint(stun_server)` donne l'adresse publique vue par un serveur STUN (sur le même socket UDP que les sessions).

### Sécurité

Chaque nœud a une identité Ed25519 (`NodeConfig::identity`, sinon générée à chaque démarrage). Le handshake échange des clés X25519 éphémères signées par les identités (transcript complet signé), dérive deux clés directionnelles via BLAKE2b, puis tout le trafic passe en AEAD (nonce de 96 bits construit à partir du compteur de paquets) avec l'en-tête comme donnée associée. La suite est négociée : l'initiateur offre un masque de suites, le répondeur choisit la plus forte en commun, et offre et choix sont signés et mêlés aux clés (pas de downgrade possible). AES-256-GCM (AES-NI + PCLMULQDQ, détectés à l'exécution, jamais émulés en logiciel) est utilisé quand les deux côtés ont l'AES matériel, sinon ChaCha20-Poly1305. `NodeConfig::enable_aes_gcm = false` force ChaCha20-Poly1305. Compteurs stricts sur TCP, fenêtre anti-rejeu de 512 paquets sur UDP.

Rekeying : l'espace des numéros de séquence de chaque sens est découpé en époques de 2^22 unités (une trame compte `1 + longueur / 64 Kio` unités), et chaque époque a sa propre clé, dérivée de la précédente par un cliquet à sens unique (`K(e+1) = BLAKE2b(clé = K(e), "zephyr/ku" ‖ e+1 ‖ suite)`). L'époque d'un paquet se déduit de son numéro de séquence, déjà authentifié : aucun message de mise à jour n'existe, donc rien à perdre, à rejouer ou à falsifier. Une clé protège au plus ~2^22 paquets et ~2^38 octets, sous les limites d'AES-GCM (RFC 9001). Le récepteur UDP garde la clé de l'époque précédente tant que la fenêtre anti-rejeu peut encore accepter un de ses paquets (paquets en retard), puis l'efface ; il ne passe à l'époque suivante que sur un paquet authentifié. `NodeStats::key_updates` compte les changements de clé d'envoi.

Les paquets qui échouent à l'authentification sont comptés (`NodeStats::decryption_failures`). Une session TCP est fermée au premier (`Error::DecryptionFailed`) ; une session UDP l'est au-delà de la limite d'intégrité de sa suite (RFC 9001 : 2^52 pour AES-GCM, 2^36 pour ChaCha20-Poly1305), pas avant, pour qu'un tiers qui usurpe l'adresse du pair ne puisse pas couper la session avec quelques paquets forgés. Une session qui atteindrait 2^62 unités de séquence est fermée plutôt que de reboucler.

- `SecurityLevel::Standard` : accepte tout pair authentifié cryptographiquement.
- `SecurityLevel::Strict` : n'accepte que `trusted_peers`, ou ce que valide `on_authenticate`. Sans liste ni callback, tout est refusé.
- `ConnectOptions::expected_key` épingle la clé attendue d'un serveur, quel que soit le niveau.

### Format de trame

Version 4 du protocole, incompatible avec les versions précédentes (la version 3 a ajouté la négociation de suite, la version 4 le rekeying par époques et les unités de séquence des grandes trames TCP). L'en-tête ne change pas de forme.

`magic(2) version(1) kind(1) flags(1) canal(1) longueur(4) séquence(8)` + corps chiffré + tag AEAD (16).

Corps d'un datagramme UDP de données, dans l'ordre :

1. `[bloc d'ack, 44 o, si AckIncluded]`
2. `[rseq u32, cseq u16, si Reliable]`
3. `[id u32, index u16, nombre u16, si Fragment]`
4. Le morceau du message.

Le message réassemblé vaut `[taille d'origine u32 si Compress]` suivi des données. Le bloc d'ack contient le premier paquet manquant, le plus grand paquet reçu, le délai d'ack en µs, puis 256 bits de SACK.

Fiabilité UDP :

- Les petits messages fiables ordonnés qui attendent dans la file (fenêtre pleine) sont regroupés dans un même datagramme quand ils sont consécutifs sur un canal (drapeau `kPacked`, `NodeStats::messages_packed`). Aucune latence ajoutée : un message qui peut partir tout de suite part tout de suite.
- Détection de perte à la QUIC (RFC 9002), sur l'ordre d'émission : un datagramme est perdu quand 3 datagrammes envoyés après lui sont acquittés, ou quand l'un d'eux l'est et qu'il est plus vieux que 9/8 du RTT (une minuterie de perte le réémet sans attendre l'ack suivant). Une réémission est jugée par rapport à ce qui a été envoyé après elle.
- Sondes : si rien ne revient après le dernier envoi, une sonde de queue (`NodeStats::tail_probes`) réémet le dernier datagramme après 2·srtt + délai d'ack + 100 µs ; ensuite, délai de sonde (PTO) = srtt + max(4·rttvar, 1 ms) + délai d'ack, doublé à chaque expiration (plafond 2 s), et chaque sonde réémet aussi le datagramme envoyé le plus tôt. Plancher du PTO : `reliable_min_rto`, 1 ms par défaut. Une session dont un datagramme reste sans ack plus de `idle_timeout` est fermée (`Error::Timeout`).
- Acks différés (250 µs ou tous les 16 paquets), immédiats en cas de trou ou de doublon mais regroupés : un seul ack par lot de datagrammes reçus (ou avant de livrer des messages), et joints aux données quand c'est possible.
- Les minuteries de la boucle suivent la prochaine échéance réelle, en O(1) par pair (fenêtre en anneau, pas de parcours des paquets en vol). Un envoi fiable depuis un thread applicatif avance le réveil de la boucle si elle dort plus longtemps (timerfd sous Linux, réveil ordinaire ailleurs). Les timers ont une précision de la microseconde sous Linux (`ppoll`, marge du timer du thread réseau réduite à 1 µs) et de la milliseconde sous Windows (`WSAPoll`), où la lib passe la résolution du timer à 1 ms pendant qu'elle tourne (`high_resolution_timers`).

## Exemples

```
zephyr_chat --port 9000 --name alice
zephyr_chat --port 9001 --name bob --connect 127.0.0.1:9000     # --udp pour UDP + hole punching

zephyr_filetransfer recv 9100 ./reçus
zephyr_filetransfer send 127.0.0.1:9100 gros_fichier.bin [--compress]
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

Mesure les primitives (AEAD, LZ4, handshake), l'établissement de connexion, l'aller-retour (comparé aux sockets bruts), le débit, et la synchronisation d'une scène 3D (N objets × FPS, sous perte, bidirectionnelle). La référence est dans `bench/results/baseline.*`, l'analyse et le plan d'amélioration dans `docs/PERFORMANCE_PLAN.md`. `tests/test_scenario.cpp` illustre l'architecture cible : serveur de rendez-vous, puis échange direct entre pairs.

## Limites actuelles

- IPv4 uniquement.
- UDP : messages limités à 64 fragments (~84 Kio). Pas de contrôle de congestion au-delà de la fenêtre fixe de 256 paquets. QUIC n'est pas implémenté.
- Le hole punching suppose que les deux pairs connaissent leurs adresses publiques respectives (via STUN puis un canal de signalisation à fournir par l'application) et appellent `connect` en même temps.
- L'API est à base de callbacks ; pas d'adaptation coroutines pour l'instant.

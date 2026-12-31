# Test réel entre deux machines

Deux binaires servent à vérifier Zephyr sur un vrai réseau, entre deux machines :

| Binaire | Où le lancer | Rôle |
| --- | --- | --- |
| `zephyr_probe_server` | sur la machine distante | écoute en TCP et en UDP sur le même port, répond, renvoie les flux demandés, produit les rapports |
| `zephyr_probe` | sur la machine locale | se connecte, déroule la batterie de tests, compare les résultats attendus et affiche le verdict |

`zephyr_probe` renvoie `0` quand toutes les vérifications passent, `1` quand une vérification échoue (y compris une
connexion impossible) et `2` sur une erreur d'arguments. C'est utilisable tel quel dans un script de CI ou un
`Makefile`.

## Compilation

### Linux (et macOS)

Avec le `Makefile` :

```
make probe -j$(nproc)
```

Les deux binaires sortent dans `build/make/release/bin/`. Avec CMake, la même chose via l'option `ZEPHYR_BUILD_PROBES` :

```
cmake -S . -B build/cmake -DZEPHYR_BUILD_PROBES=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake --target zephyr_probe_server zephyr_probe -j
```

### Windows

Deux chemins, tous deux produisent les deux mêmes exécutables :

```
:: CMake (Visual Studio 2022 ou Ninja + MSVC)
cmake -S . -B build\cmake -DZEPHYR_BUILD_PROBES=ON
cmake --build build\cmake --config Release --target zephyr_probe_server zephyr_probe
:: -> build\cmake\probe\Release\zephyr_probe.exe et zephyr_probe_server.exe
::    (générateur mono-configuration : build\cmake\probe\)
```

```
:: Makefile depuis un terminal MSYS2 / MinGW-w64
make OS=Windows_NT probe -j
:: -> build\make\release\bin\zephyr_probe.exe et zephyr_probe_server.exe
```

Depuis Linux, avec `mingw-w64` installé, la même cible produit les `.exe` sans machine Windows :

```
# depuis Linux ou MSYS2, avec mingw-w64 dans le PATH
make OS=Windows_NT BUILD=win CC=x86_64-w64-mingw32-gcc CXX=x86_64-w64-mingw32-g++ \
     AR=x86_64-w64-mingw32-ar probe -j$(nproc)
# -> build/make/win/bin/zephyr_probe.exe et zephyr_probe_server.exe
```

Les deux cibles `.exe` sont en x86-64, sous-système console, et ne dépendent que des DLL système ; `zephyr_tests.exe`,
`zephyr_chat.exe`, `zephyr_filetransfer.exe` et `zephyr_bench.exe` se compilent avec les mêmes commandes (`tests`,
`examples`, `bench`).

Sous MinGW, la cible passe `-static` : les `.exe` ne dépendent que des DLL système (`WS2_32`, `bcrypt`, `winmm`,
UCRT fournie avec Windows 10/11). Rien d'autre à copier avec eux. Le projet se compile aussi en x64 avec MSVC via
CMake ; les pragmas `#pragma comment(lib, ...)` sont réservés à MSVC et les bibliothèques sont passées explicitement
sous MinGW.

La cible `probe` produit aussi `zephyr_netem` et `zephyr_rendezvous` (serveur de rendez-vous, voir plus bas ; seul :
`make rendezvous` ou `--target zephyr_rendezvous`).

Les binaires sont statiques vis-à-vis de Zephyr : copier `zephyr_probe_server` (ou `.exe`) sur la machine distante
suffit, aucune bibliothèque n'est à installer.

## Déploiement

Sur la machine distante (celle qui écoute) :

```
scp build/make/release/bin/zephyr_probe_server cible:~
ssh cible ./zephyr_probe_server --port 9000 --name machine-distante
```

Sur une cible Windows, le même binaire se lance depuis `cmd` ou PowerShell :

```
.\zephyr_probe_server.exe --port 9000 --name machine-distante
```

Sur la machine locale :

```
./build/make/release/bin/zephyr_probe 192.168.1.42:9000
```

Le serveur affiche au démarrage son port, sa clé publique et la version du protocole :

```
zephyr_probe_server 0.2.0
listening on 0.0.0.0:9000 (TCP and UDP)
identity 3f0c...b7a1
protocol 9, Ctrl-C to stop
```

Il tourne jusqu'à `Ctrl-C` (`SIGINT`/`SIGTERM`), accepte plusieurs clients successifs ou simultanés, et journalise
chaque étape avec un horodatage.

### Pare-feu et NAT

Les deux transports doivent joindre le même port :

- TCP pour le canal de contrôle et les flux TCP ;
- UDP pour les flux UDP (y compris fiables).

```
sudo ufw allow 9000/tcp
sudo ufw allow 9000/udp
```

Sous Windows, la première écoute déclenche normalement une demande d'autorisation du pare-feu ; sinon, en PowerShell
en administrateur :

```
New-NetFirewallRule -DisplayName "Zephyr probe TCP" -Direction Inbound -Protocol TCP -LocalPort 9000 -Action Allow
New-NetFirewallRule -DisplayName "Zephyr probe UDP" -Direction Inbound -Protocol UDP -LocalPort 9000 -Action Allow
```

Un profil réseau classé « Public » filtre plus que « Privé » : vérifiez le profil actif si le port reste injoignable.

Derrière un NAT, redirigez le port TCP **et** le port UDP vers la machine distante. Sans `--punch` ni `--rendezvous`
(voir plus bas), le test ne fait pas de hole punching : il suppose qu'un des deux côtés est joignable directement (ou qu'un tunnel/redirection existe). Si seule
la moitié TCP fonctionne, `zephyr_probe --udp` échoue au handshake UDP tandis que `--tcp` passe : c'est le symptôme
d'un port UDP filtré.

### Sans toucher à la box : hole punching manuel

Quand aucun des deux PC n'est joignable (box non configurable, réseaux différents), `--punch` fait passer le test sans
redirection de port ni serveur. Chaque côté demande son adresse publique à un serveur STUN, l'affiche sur une ligne, et
les deux personnes s'échangent ces lignes par message. Les deux machines se connectent ensuite en même temps : les box
s'ouvrent l'une pour l'autre. UDP seulement ; la phase TCP est sautée. La phase de perte simulée (`udp-loss`) tourne sur la même session : la perte est activée à chaud (`Node::set_udp_loss_simulation`), sans second hole punching. Avec `--loss 0` elle est sautée.

```
:: PC distant (ami)
zephyr_probe_server.exe --punch --port 9000

:: PC local (toi)
zephyr_probe.exe --punch
```

Chaque programme affiche (exemple réel) :

```
public address seen by STUN: 88.161.243.197:9100
NAT mapping is stable across destinations: hole punching should work.
key: ea1de8a7...9421

Send this line to your peer:

    88.161.243.197:9100 ea1de8a76bed35ea23990f5d0a563b86c27f1252f80228a6064238581c679421

Paste the line your peer sent you (ADDRESS KEY [LOCAL]) and press Enter:
>
```

Déroulé :

1. Lancer les deux commandes. Chacun envoie à l'autre **sa ligne** `IP:PORT CLÉ` (copier-coller du message).
2. Chacun colle la ligne reçue à l'invite et valide. Pas besoin de le faire à la seconde près : les deux côtés
   réessaient pendant 180 s.
3. Le testeur déroule la batterie ; le serveur journalise. La clé collée est épinglée : elle authentifie l'autre PC.

Si un côté connaît déjà la ligne de l'autre, il peut la passer en argument et sauter la saisie :

```
zephyr_probe.exe --punch 88.161.243.197:9100 --expect-key ea1de8a7...9421
zephyr_probe_server.exe --punch --port 9000 --peer 203.0.113.7:51234
```

Options : `--stun HOST:PORT` change le serveur STUN (`none` le saute, pour un test en loopback), `--port N` fixe le port
UDP local côté testeur. Pas de pare-feu à ouvrir en principe (le trafic de retour d'un flux sortant passe), sauf
si le pare-feu bloque aussi le sortant.

Quand ça échoue :

| Message | Cause probable |
| --- | --- |
| `WARNING: the public port changes with the destination ... symmetric NAT` | NAT symétrique ou CGNAT (4G/5G, certains FAI) : la perforation échouera. Il faut un relais ou un VPN maillé (Tailscale, ZeroTier). |
| `STUN lookup failed` | UDP sortant vers `stun.l.google.com:19302` bloqué : essayer `--stun` avec un autre serveur. |
| `timeout after 180000 ms: the peer did not start in time` | l'autre n'a pas collé la ligne à temps, ou une des lignes était fausse (IP, port ou clé recopiés de travers). |

Le mode manuel reste disponible ; le serveur de rendez-vous ci-dessous évite le copier-coller. Les points restant à valider sont dans `docs/ROADMAP.md`.

### Hole punching avec un serveur de rendez-vous : `zephyr_rendezvous`

Au lieu de s'échanger les lignes à la main, les deux PC s'inscrivent dans un même **salon** (un nom convenu à
l'avance) sur un petit serveur public, `zephyr_rendezvous`. Le serveur répond à chacun avec l'adresse publique qu'il a
vue (le travail de STUN, sans recherche STUN séparée) et, dès que le deuxième arrive, envoie à chacun l'adresse et la
clé de l'autre avec une heure de départ commune (dans 500 ms). Les deux se connectent alors au même moment, comme en
mode manuel. Il faut une machine avec une IP publique et **un port UDP ouvert** (un VPS à quelques euros suffit) :

```
:: sur le VPS (port UDP 9300 ouvert dans son pare-feu) ; --public : le nom ou l'IP que les clients utilisent
zephyr_rendezvous --port 9300 --public vps.example.org

:: PC distant (ami)
zephyr_probe_server.exe --rendezvous vps.example.org:9300 --room partie-du-soir --port 9000

:: PC local (toi)
zephyr_probe.exe --rendezvous vps.example.org:9300 --room partie-du-soir
```

Chaque côté affiche :

```
key: ea1de8a76bed35ea23990f5d0a563b86c27f1252f80228a6064238581c679421
waiting in room 'partie-du-soir' on 198.51.100.10:9300 (local port 9000) for up to 180 s
public address seen by the rendezvous server: 88.161.243.197:9000
peer: 203.0.113.7:51234 0fc869d9c457d49dfece48a5904b0303cb07a52b5b697b6f760363a16f7abe83
punching towards 203.0.113.7:51234, waiting for the peer (up to 180 s)
```

- Le premier arrivé attend jusqu'à 180 s ; il réinscrit le salon chaque seconde, ce qui garde aussi l'ouverture dans
  sa box.
- L'inscription part du socket de la session : l'adresse vue par le serveur est bien celle que la session utilisera.
- La clé reçue du serveur est **épinglée** : la session est refusée si l'autre PC n'a pas cette clé. Le serveur ne voit
  que des adresses et des clés publiques ; le contenu reste chiffré de bout en bout. Mais quiconque devine le nom du
  salon peut s'y inscrire à la place de l'ami : choisir un nom peu devinable, ou ajouter `--expect-key CLÉ` (la clé
  de l'ami, reçue par un autre canal) la clé attendue est envoyée au serveur (signée avec l'inscription), qui refuse alors tout autre arrivant dans le
  salon (`the room holds a different key`) et laisse le salon attendre le bon.
- Le serveur ouvre aussi un **second port UDP** (le port suivant, ou un port libre) et l'annonce aux clients : le
  testeur lui envoie une sonde depuis le socket de la session et compare l'adresse publique vue des deux ports. Si le
  port change, il affiche `WARNING: the public port changes with the destination (symmetric NAT or CGNAT)` ; sinon
  `NAT mapping is stable across destinations`. **Ouvrir aussi ce port UDP dans le pare-feu du VPS** (le port suivant
  par défaut, affiché au démarrage : `probe port N`) ; sans lui, pas de verdict (le rendez-vous marche quand même).
- `--rendezvous` remplace `--punch`/`--peer`/`HOST:PORT` ; le reste des options est inchangé (`--scene`, `--port`...).

Limites anti-abus du serveur (réglables, voir `zephyr_rendezvous --help`) : un salon qui n'est plus rafraîchi expire
après 30 s (10 min au plus dans tous les cas), 10 000 salons en attente au plus et 4 par adresse IP, 10 datagrammes par
seconde par IP (rafale de 20). Une inscription est signée par la clé inscrite et ne sert qu'une fois : rejouée (même
plus tard, ou depuis une autre adresse), elle est refusée. Une fois les deux pairs présentés, le serveur oublie le
salon. Toutes les 10 s il affiche un compteur (`rooms`, `introductions`, refus par motif).

En local, pour essayer sans VPS :

```
zephyr_rendezvous --port 9300 --bind 127.0.0.1
zephyr_probe_server.exe --bind 127.0.0.1 --port 9101 --rendezvous 127.0.0.1:9300 --room essai
zephyr_probe.exe --rendezvous 127.0.0.1:9300 --room essai --quick
```

Quand ça échoue :

| Message | Cause probable |
| --- | --- |
| `rendezvous failed: timeout (no peer joined the room, or the server cannot be reached ...)` | l'autre n'est pas venu dans les 180 s, nom de salon différent, ou port UDP du serveur filtré (VPS ou pare-feu local) |
| `rendezvous failed: rejected by the rendezvous server` | serveur plein ou trop de salons ouverts depuis cette IP |
| `someone else joined room` | la clé présente dans le salon n'est pas celle de `--expect-key` : changer de nom de salon |
| `timeout ... the peer did not start in time, or a NAT blocks hole punching` | rendez-vous réussi mais perforation impossible : NAT symétrique ou CGNAT d'un côté (relais nécessaire) |

### Test « scène » : état de joueurs en continu (cas d'un FPS)

`--scene` remplace la batterie par le test qui ressemble à l'usage réel : le jeu calcule la position des joueurs et la
**diffuse en continu** ; l'autre PC l'affiche sans rien recalculer. Chaque côté envoie, à cadence fixe, l'état de N
joueurs en messages UDP **non fiables et séquencés** (`Sequenced` : aucun accusé, aucune retransmission, un message en
retard est ignoré plutôt que livré périmé), et mesure ce qu'il reçoit. Le chiffrement reste actif : il coûte quelques
microsecondes par message.

```
zephyr_probe_server.exe --punch --port 9000                    :: PC distant
zephyr_probe.exe --punch --scene                               :: PC local, 30 s, 60 Hz, 24 joueurs
zephyr_probe.exe --punch --scene --scene-rate 120 --scene-players 32 --scene-duration 120
zephyr_probe.exe IP:PORT --scene --json scene.json --csv scene.csv   :: sans hole punching
```

Le flux est constant mais jamais un flot : exactement `--scene-rate` messages par seconde dans chaque sens (60 × 1 000 o
≈ 480 kbit/s par défaut). Un tick qui ne peut pas partir (file pleine) est abandonné, pas renvoyé ; un tick en retard
de plus d'une période décale le calendrier au lieu de rattraper en rafale.

Mesures, sans horloge commune entre les deux PC :

| Mesure | Définition |
| --- | --- |
| `round trip` | chaque message renvoie le dernier reçu et le temps pendant lequel il a été gardé : un échantillon d'aller-retour par message, sur l'horloge de l'émetteur |
| `one-way estimate` | RTT mini / 2 + variation du délai (arrivée − envoi, moins le minimum de sa seconde). Suppose un chemin symétrique. |
| `loss` | messages remis à la bibliothèque par l'émetteur − messages reçus |
| `stalls` / `max gap` | écart entre deux arrivées plus long qu'une période + le budget : un à-coup visible à l'écran |
| `jitter` | gigue RFC 3550, insensible à l'horloge |
| `late ticks`, `backpressure drops` | l'émetteur a tenu sa cadence sans déborder |

Verdicts : latence p99 sous `--scene-budget` (20 ms par défaut), perte sous `--scene-loss` (1 %), aucun *stall*, cadence
tenue. Avec `--tcp` ou `--both`, le même test passe en TCP (ordonné, fiable) pour comparer : une perte y devient un
à-coup.

Une ligne par seconde (`rx`, plus grand écart, RTT moyen) permet de voir **quand** un incident arrive. La variation de
délai est calculée par blocs d'une seconde : un ralentissement qui dure plus longtemps apparaît dans le RTT, pas dans la
variation.

### Réseau émulé sur une seule machine : `zephyr_netem`

Pour essayer un lien lent, long ou qui perd des paquets sans quitter son PC (Windows n'a pas `tc netem`),
`zephyr_netem` fait passer les datagrammes par deux tuyaux (un par sens) avec délai, débit limité, file d'attente finie
(les paquets en trop sont perdus, comme sur un routeur), perte aléatoire et gigue :

```
zephyr_probe_server.exe --port 9100
zephyr_netem.exe --listen 9200 --to 127.0.0.1:9100 --delay 6 --rate 150 --queue 256
zephyr_probe.exe 127.0.0.1:9200 --udp --duration 2000 --loss 0
```

`--delay MS` est le délai dans chaque sens (RTT = le double), `--rate MBIT` le débit du goulot, `--queue KB` sa file,
`--loss PCT` une perte aléatoire en plus, `--jitter MS` un délai aléatoire (peut réordonner). Un seul client à la fois.
`--no-cc` (sonde et serveur) coupe le contrôle de congestion pour comparer. L'émulateur valide le comportement, pas un
vrai réseau : le dernier mot revient au test réel.

`zephyr_netem` accepte aussi `--dup PCT` (paquets livrés deux fois), `--reorder PCT` et `--reorder-delay MS` (paquets
retenus 10 ms par défaut, que les suivants doublent).

### Conditionneur intégré à la bibliothèque

Sans processus intermédiaire, la bibliothèque sait elle-même dégrader ses envois (`NodeConfig::network`, de type
`NetworkConditions`, éteint par défaut ; `Node::set_network_conditions` et `Node::set_udp_loss_simulation` les changent
en cours de route). Elle ajoute, aux datagrammes que **ce nœud** envoie : délai, gigue, duplication, réordonnancement et
débit plafonné avec une file finie (tail drop), après la perte aléatoire de `udp_loss_simulation`. Le plafond de débit
s'applique d'abord, puis le délai et la gigue (les datagrammes restent dans l'ordre sauf demande de réordonnancement),
puis la duplication. Les délais sont servis par un thread dédié, créé au premier usage ; hors conditionneur, le chemin
d'envoi n'est pas modifié (aucun coût).

La sonde et le serveur exposent les mêmes réglages :

```
zephyr_probe_server.exe --port 9100 --latency 20 --jitter 5 --dup 1 --reorder 2 --bandwidth 8
zephyr_probe.exe 127.0.0.1:9100 --scene --latency 20 --jitter 5 --dup 1 --reorder 2 --bandwidth 8 --net-loss 1
```

| Option | Effet |
| --- | --- |
| `--latency MS` / `--jitter MS` | délai aller simple ajouté à chaque envoi et variation (± MS) |
| `--dup PCT` | pourcentage de datagrammes envoyés deux fois |
| `--reorder PCT` / `--reorder-delay MS` | pourcentage de datagrammes retenus (10 ms par défaut) pour être doublés par les suivants |
| `--bandwidth MBIT` / `--queue KB` | débit du goulot et file (par défaut 100 ms de débit, 16 Kio au moins) ; l'excédent est perdu |
| `--net-loss PCT` | perte aléatoire sur les envois de ce côté (sert au test `--scene` ; la batterie a `--loss`) |

Le réglage agit sur les envois de **ce processus** seulement : pour un lien symétrique, donnez les mêmes options aux
deux programmes (le RTT vaut alors deux fois `--latency`). Le test `--scene` les applique à son flux ; les verdicts de
latence et de perte se jugent alors contre ces conditions (un `--latency 15` fait échouer un budget de 20 ms, c'est
voulu). Dans la batterie complète, la phase `udp-loss` attend une perte exacte : ne pas combiner avec `--net-loss`.
Différence avec `zephyr_netem` : le conditionneur intégré est dans le processus (un seul client, plusieurs clients,
n'importe quel programme qui utilise la bibliothèque), `zephyr_netem` est extérieur et mesure donc aussi le noyau.

Mesure de référence (Windows, boucle locale, 5 s, `--scene --quick`, `--latency 8 --jitter 3 --dup 2 --reorder 3
--net-loss 1` des deux côtés) : RTT p50 16,8 ms (2 × 8 ms), un message sur 301 perdu côté client, 0 *stall* ; le verdict
de latence p99 échoue (21 ms contre un budget de 20) comme il le doit.

### Entre la recherche d'adresse STUN et la connexion

- **Maintien du NAT.** Une box oublie la correspondance de port après ~30 s de silence. Après
  `discover_public_endpoint`, le nœud renvoie une requête STUN au même serveur toutes les 15 s
  (`NodeConfig::nat_keepalive_interval`, `0` pour couper) tant qu'aucune session UDP n'existe ; `NodeStats::nat_keepalives`
  les compte. Dès qu'une session démarre (`connect` ou pair entrant), ses propres paquets suffisent.
- **Hairpin NAT.** Deux PC derrière la même box ne peuvent pas toujours se joindre par l'adresse publique (la box doit
  renvoyer vers l'intérieur un paquet destiné à sa propre adresse externe). `--punch` teste cela après la recherche STUN
  (`Node::test_hairpin`) et l'affiche : si la box ne le fait pas, il indique l'adresse locale à donner à la place.
  `choose_peer_endpoint(own_public, peer_public, peer_local)` choisit l'adresse locale du pair quand les deux adresses
  publiques ont la même IP. La ligne échangée à la main contient l'adresse locale en 3e champ (`IP:PORT CLÉ IP_LOCALE:PORT`) et le rendez-vous la transmet aussi : le testeur tente l'adresse publique et l'adresse locale du pair en parallèle (`Node::connect_candidates`), la première qui répond gagne.

## Options

### Serveur

```
zephyr_probe_server [--port N] [--bind ADDR] [--name NAME]
                    [--seed HEX] [--trust-key HEX]... [--quiet]
```

| Option | Effet |
| --- | --- |
| `--port N` | port d'écoute TCP+UDP (9000 par défaut, `0` = port éphémère, affiché au démarrage) |
| `--bind ADDR` | adresse d'écoute (`0.0.0.0` par défaut ; `127.0.0.1` pour un test purement local) |
| `--name NAME` | nom renvoyé au testeur, utile pour distinguer plusieurs cibles |
| `--seed HEX` | identité Ed25519 stable (64 caractères hexadécimaux), pour que la clé ne change pas d'un lancement à l'autre |
| `--trust-key HEX` | n'accepte que ce pair (répétable), passe la sécurité en mode Strict |
| `--quiet` | ne journalise que les erreurs |
| `--punch` / `--peer ADDR [KEY]` / `--stun HOST:PORT` / `--expect-key HEX` | hole punching manuel (voir plus haut) |
| `--rendezvous HOST:PORT --room NAME` | hole punching via `zephyr_rendezvous` (voir plus haut) |

### Testeur

```
zephyr_probe HOST:PORT [--tcp|--udp|--both] [--quick] [--duration MS] [--rtt N]
                       [--loss PCT] [--no-reverse] [--queued]
                       [--expect-key HEX] [--seed HEX] [--timeout SEC]
                       [--json FILE] [--csv FILE] [--verbose]
```

| Option | Effet |
| --- | --- |
| `--tcp` / `--udp` / `--both` | transports testés (`--both` par défaut : TCP puis UDP, deux connexions distinctes) |
| `--quick` | 100 échantillons de RTT au plus, 300 ms par cas de débit, charges d'intégrité divisées par 5 : un passage en quelques secondes |
| `--duration MS` | durée de chaque cas de débit (1000 ms par défaut) |
| `--rtt N` | échantillons par taille de message pour la latence (300 par défaut, de 10 à 100 000) |
| `--loss PCT` | perte simulée à l'émission sur les flux UDP non fiables (2 % par défaut, `0` désactive la phase) |
| `--no-reverse` | saute le débit descendant (serveur → client) |
| `--queued` | passe les envois de débit TCP et UDP non fiables par la file du thread réseau au lieu de l'envoi direct ; un message refusé sous backpressure est compté comme perdu, et la vérification devient « livrés + perdus = envoyés » |
| `--expect-key HEX` | épingle la clé publique du serveur : toute autre clé fait échouer la connexion |
| `--seed HEX` | identité Ed25519 stable du testeur (utile avec `--trust-key` côté serveur) |
| `--timeout SEC` | délai par opération (30 s par défaut) |
| `--json FILE` | rapport machine complet (métriques + verdict par vérification) |
| `--csv FILE` | ajoute une ligne par métrique au fichier CSV (en-tête créé au besoin) |
| `--verbose` | affiche chaque flux au fil de l'eau |
| `--punch` / `--stun HOST:PORT` / `--port N` | hole punching manuel (voir plus haut) |
| `--rendezvous HOST:PORT --room NAME` | hole punching via `zephyr_rendezvous` ; la clé reçue est épinglée, `--expect-key` doit alors lui correspondre |
| `--scene` | test de synchronisation d'état (UDP seul, sauf `--tcp`/`--both`) |
| `--scene-rate HZ` / `--scene-players N` | cadence (60) et joueurs par message (24, 40 o chacun) |
| `--scene-duration S` | durée en secondes (30 ; 10 avec `--quick`) |
| `--scene-budget MS` / `--scene-loss PCT` | seuils du verdict : latence aller simple (20) et perte (1) |

## Ce qui est testé

Chaque transport (TCP puis UDP) passe la même batterie, avec des tailles adaptées au MTU pour UDP.

1. **Handshake** — établissement de la connexion et mesure du temps.
2. **Hello** — nom et clé publique du serveur : vérifie que l'on parle bien à la cible attendue.
3. **Latence** — aller-retour sur 32 B, 512 B et 1200 B. Affiche p50, p90, p99 et max, plus le nombre de réponses.
   Un message perdu fait échouer la vérification, donc la latence est aussi un test de fiabilité.
4. **Intégrité** — écho octet pour octet de 32 B à 4 Mio (60 Kio pour UDP, la limite de fragmentation), avec
   vérification FNV-1a des deux côtés. Un seul octet différent fait échouer le test.
5. **Débit montant** — client → serveur, un cas par taille (64 B à 1 Mio, plus des charges texte compressibles).
   Pour chaque cas : débit en Mio/s, messages/s, taux de livraison, perte, retransmissions.
6. **Compression** — les cas marqués `+lz4` doivent être livrés avec le drapeau de compression et un contenu intact.
7. **Débit descendant** — serveur → client, mêmes mesures dans l'autre sens.
8. **Fiabilité UDP sous perte** — avec `--loss`, le client jette volontairement un pourcentage de ses datagrammes
   non fiables en sortie :

   - un flux `Reliable` doit livrer exactement une fois chaque message, sans doublon, sans réordonnancement, et le
     nombre de retransmissions doit être strictement positif (la réparation a bien servi) ;
   - un flux non fiable doit perdre approximativement le taux configuré et ne rien retransmettre.
9. **Protocole propre** — aucun message malformé, aucune erreur de protocole signalée par le serveur pendant tout le
   passage.

Un passage complet (`--both`, valeurs par défaut) dure une vingtaine de secondes et produit 35 vérifications.
`--quick` en produit autant en quelques secondes, avec moins d'échantillons.

## Lire le résultat

```
== tcp throughput: client -> server (1000 ms per case) ==
  case                    MiB/s     msg/s       deliv.   loss     retrans
  1200B                   1119.8    978484      100.0%   0.00%    0
  1MiB                    866.9     867         100.0%   0.00%    0        backpressure 121

[PASS] tcp/throughput                    7/7 cases completed, reliable cases delivered exactly once
```

| Colonne | Signification |
| --- | --- |
| `MiB/s` | débit utile, mesuré sur la charge des messages (pas sur le fil, donc hors en-têtes, tags AEAD et compression) |
| `msg/s` | messages applicatifs par seconde |
| `deliv.` | messages uniques reçus / messages envoyés, vu par le récepteur |
| `loss` | perte mesurée sur les flux non fiables |
| `retrans` | retransmissions (minuterie + rapides) observées pendant le cas |
| `backpressure` | nombre de fois où `send_to` a renvoyé `WouldBlock` : le lien était saturé, ce qui est normal en débit |

Le résumé final donne le nombre de vérifications passées et le verdict :

```
== summary ==
  checks 35/35 passed
  elapsed 23.9 s
  RESULT: PASS
```

En cas d'échec, la ligne `[FAIL]` porte le détail (par exemple `2/50 identical`, `timeout`, `connection failed`) et le
code de sortie vaut `1`.

### Rapport machine

`--json` écrit un objet avec les métadonnées (`target`, `started`, `elapsed_s`, `pass`, `checks_total`,
`checks_passed`), la liste des `checks` (`scope`, `name`, `pass`, `detail`) et les `metrics` (`group`, `name`,
`metric`, `value`, `unit`). `--csv` écrit les mêmes métriques en lignes `group,name,metric,value,unit`, pratique pour
comparer deux machines ou deux versions :

```
./zephyr_probe 192.168.1.42:9000 --json /tmp/run.json --csv /tmp/runs.csv
```

## Sécurité

Par défaut le testeur accepte n'importe quelle clé : le test vérifie que le chiffrement fonctionne, pas l'identité du
pair. Pour épingler une machine :

```
# sur la machine distante, identité stable
./zephyr_probe_server --port 9000 --seed <64 hex>

# en local, on refuse toute autre clé
./zephyr_probe 192.168.1.42:9000 --expect-key <64 hex>
```

Dans l'autre sens, le serveur peut n'accepter qu'un testeur connu (mode Strict) :

```
./zephyr_probe_server --port 9000 --trust-key <clé du testeur>
./zephyr_probe 192.168.1.42:9000 --seed <même clé>
```

Une clé inattendue donne `untrusted peer` côté client et un code de sortie `1`. La clé du serveur est affichée au
démarrage et rappelée par `zephyr_probe` dans la ligne `hello`.

## Comprendre les chiffres

- **Loopback n'est pas représentatif.** Sur `127.0.0.1`, les débits atteignent plusieurs Gio/s et la latence est de
  l'ordre de 20 µs : c'est utile pour valider le fonctionnement, pas pour juger un réseau.
- **Le débit est celui de bout en bout**, application comprise. Sur un lien 1 Gbit/s, attendez au mieux ~110 Mio/s.
  Un écart entre `tcp` et `udp` au-delà de quelques pour cent indique un goulot ailleurs (CPU, IRQ, MTU).
- **`+lz4` n'accélère pas forcément sur loopback** : la compression coûte du CPU et le fil n'est pas le facteur
  limitant. Sur un lien lent, elle paye. Le motif texte du test est calibré pour un rapport d'environ 2:1, comme des
  journaux ou du JSON réels.
- **La latence UDP et TCP doit être proche** ; un écart net sur UDP signale une file d'attente ou une perte.
- **`retrans` non nul sans perte configurée** signale un réseau qui perd ou réordonne réellement.
- **`deliv.` inférieur à 100 % sur un flux fiable** est un échec, pas une mesure.
- Le temps CPU consommé par un test de débit à haute cadence (64 B) est important : sur une machine chargée, les
  chiffres baissent. Relancer pour confirmer avant de conclure.

## Limites

- IPv4 par défaut ; `--ipv6` active la double pile (voir le tableau « Tests qui demandent une personne »).
- Hole punching en UDP seulement (manuel ou via `zephyr_rendezvous`). Le relais (`--relay`) prend le relais quand la
  perforation échoue, mais il n'a pas encore été essayé derrière un vrai NAT symétrique ou CGNAT. Le serveur de
  rendez-vous n'a été essayé qu'en local (loopback), pas encore sur un VPS entre deux box.
- UDP : 60 Kio maximum par message contrôlé (fragmentation), Découverte du MTU du chemin activée par défaut
  (`NodeConfig::mtu_discovery`) : la taille des paquets monte jusqu'à la MTU mesurée, la ligne `path MTU found` le montre.
- La perte simulée ne s'applique qu'aux envois du client (phase `udp-loss`) ; elle ne modélise pas la perte sur le
  chemin retour.
- Le test de débit utilise des messages de taille fixe générés à la volée : il ne remplace pas un test applicatif avec
  de vraies données, seulement un test de la couche transport.
- Pendant un flux descendant compressé, le récepteur décompresse plus vite qu'il ne consomme si le lien est très
  rapide ; le volume est plafonné (512 Mio par cas) et la mémoire du processus peut monter à quelques centaines de
  Mio. C'est normal sur loopback, sans incidence sur un réseau réel.

## Dépannage

| Symptôme | Cause probable |
| --- | --- |
| `connection failed` | port TCP fermé, mauvaise adresse, pare-feu, serveur pas encore prêt |
| handshake TCP OK, handshake UDP en `timeout` | port UDP filtré ou redirigé différemment du TCP |
| `untrusted peer` | clé inattendue : `--expect-key` ou `--trust-key` ne correspond pas |
| `server did not acknowledge the stream` | serveur tué pendant le test, ou `--timeout` trop court sur un lien très lent |
| `checks 34/35` avec `udp-loss/unreliable` | perte mesurée trop éloignée du taux configuré (lien saturé, ou machine surchargée) |
| `udp-loss/unreliable` avec une perte mesurée bien supérieure au taux configuré, `RcvbufErrors` qui monte dans `/proc/net/snmp` du serveur | tampon de réception UDP du serveur trop petit : Linux plafonne `SO_RCVBUF` à `net.core.rmem_max` (208 Ko par défaut), une rafale de quelques centaines de datagrammes le déborde. Le test fait une pause toutes les 16 émissions pour l'éviter ; pour un débit élevé sur le serveur, `sysctl -w net.core.rmem_max=8388608` |
| débits très bas sur une seule machine | processus épinglé sur un cœur saturé, ou boucle réseau partagée avec un autre test |

## Laboratoire de NAT (sans VPS ni deuxième machine)

`tests/natlab/` monte, dans un conteneur Docker privilégié, deux réseaux domestiques derrière de vrais NAT Linux
(iptables, conntrack) et un serveur public (`zephyr_rendezvous` avec relais et STUN), le tout dans des espaces de noms
réseau. Les vrais binaires `zephyr_probe` et `zephyr_probe_server` y tournent. Ce n'est pas un vrai opérateur (pas de
CGNAT réel, pas de latence ni de perte), mais le noyau fait la traduction d'adresses pour de vrai.

```
docker build -t zephyr-ci -f tests/natlab/Dockerfile tests/natlab   # une fois
tests/natlab/run.sh cone cone punch          # NAT1 NAT2 scénario
WAN_MTU=1280 tests/natlab/run.sh cone cone punch
```

| NAT du testeur | NAT du serveur | Résultat observé (2026-12-16) |
| --- | --- | --- |
| cone | cone | `udp/path direct`, `RESULT: PASS` ; la sonde dit `NAT mapping is stable across destinations` |
| symétrique | cone | détection : `the public port changes with the destination` ; après 15 s `falling back to the relay`, `udp/path relayed`, `PASS` |
| symétrique | symétrique | idem, relayé, `PASS` |
| symétrique | cone, sans relais (`nopunch`) | pas de session (délai dépassé) : c'est ce que le relais corrige |
| cone, chemin de 1 280 octets (`WAN_MTU`) | cone | `path MTU found: 1251 bytes per datagram`, `PASS` |

Un piège de laboratoire : un routeur Linux qui laisse passer jusqu'à lui le premier paquet du pair garde une entrée de suivi
qui prend le port que sa propre correspondance voulait, et change le port : la perforation échoue alors à tort. Le
laboratoire fait comme une box (il jette ce qui arrive au routeur lui-même).

## Tests qui demandent une personne

Les tests automatiques (`zephyr_tests`) couvrent la logique de chaque fonction sur loopback et avec des faux serveurs.
Ce qui suit ne peut pas être automatisé : il faut un vrai réseau, un vrai NAT ou un déplacement. À chaque ligne, le
résultat attendu est donné ; noter la date, les deux réseaux et le verdict.

| Fonction | Test à faire | Résultat attendu |
| --- | --- | --- |
| Rendezvous sur VPS | `zephyr_rendezvous` sur un VPS (port UDP 9300 **et** le port de sonde ouverts), puis `zephyr_probe_server --rendezvous` et `zephyr_probe --rendezvous` depuis deux connexions domestiques différentes, même salon | les deux affichent `peer:` puis la batterie passe (`RESULT: PASS`) |
| Détection de NAT symétrique | même test depuis un box classique, puis depuis un partage de connexion 4G/5G (CGNAT) | box : `NAT mapping is stable across destinations` ; 4G/5G : `WARNING: the public port changes ...` (si le verdict manque, le port de sonde est filtré) |
| Salon deviné | une troisième machine s'inscrit dans le salon avant l'ami, puis l'ami arrive avec `--expect-key` | l'ami reçoit `the room holds a different key` ; la troisième machine n'est jamais présentée |
| Relais (NAT symétrique) | `zephyr_rendezvous --relay-port 9400` sur le VPS (ports UDP 9300, sonde, 9400 ouverts) ; une machine derrière un partage 4G/5G (CGNAT), l'autre sur une box normale : `zephyr_probe_server --rendezvous VPS:9300 --room X --relay VPS:9400 --relay-rate ...` puis `zephyr_probe --rendezvous VPS:9300 --room X --relay VPS:9400` | après 15 s : `falling back to the relay`, puis `udp/path  relayed`, batterie `PASS` (relancer le relais avec `--relay-rate 200000` pour que le test de débit ne soit pas limité) |
| Deux PC derrière la même box | les deux PC sur le même réseau local (même box, pas de hairpin NAT idéalement), `zephyr_probe_server` et `zephyr_probe` avec `--rendezvous` (ou `--punch` : la ligne contient maintenant l'adresse locale en 3e champ) | `udp/path  direct`, la session s'établit via l'adresse locale si la box ne fait pas de hairpin NAT (`remote` = adresse 192.168.x.y) |
| STUN propre | `zephyr_rendezvous --stun-port 3478` sur le VPS (port UDP 3478 ouvert), puis `zephyr_probe_server --punch --stun VPS:3478` depuis une box | `public address seen by STUN:` affiche l'adresse publique réelle de la box (la même que celle donnée par un site « quelle est mon IP ») |
| IPv6 | deux machines avec une adresse IPv6 globale (ou un tunnel) : `zephyr_probe_server --ipv6 --port 9000` d'un côté, `zephyr_probe --ipv6 "[ADRESSE_IPV6]:9000"` de l'autre, puis la même chose avec `--rendezvous` (serveur lancé avec `--bind ::`) | `RESULT: PASS`, `remote` affiche une adresse `[...]` ; vérifier aussi qu'un pair IPv4 se connecte au même serveur |
| Migration Wi-Fi vers 4G | serveur : `zephyr_probe_server --port 9000` sur le VPS ; client (téléphone en partage de connexion, ou PC portable avec Wi-Fi et clé 4G) : `zephyr_probe VPS:9000 --udp --scene --scene-duration 120`. Pendant le test, couper le Wi-Fi pour que le trafic passe sur la 4G (puis, dans un second test, l'inverse) | le serveur journalise `peer N moved from ANCIENNE_ADRESSE to NOUVELLE_ADRESSE` ; le test `--scene` continue sans fermer la session (`stalls` : quelques secondes au plus, la durée de la coupure + 1 aller-retour), `RESULT` ne contient pas `connection closed` |
| Changement d'antenne 4G (déplacement) | même test, en marchant ou en voiture pendant 5 minutes ou plus avec un téléphone en partage de connexion, de façon à changer d'antenne ou de cellule | la session survit ; si le NAT de l'opérateur change le port, le serveur journalise `moved from ... to ...` (une ou plusieurs fois) ; noter le nombre de `stalls` et leur durée max |
| Migration, NAT qui change de port | derrière une box, redémarrer la box ou vider sa table NAT pendant un test `--scene` | même chose : `moved from` côté serveur, session intacte |
| Maintien du NAT (15 s) | `zephyr_probe_server --punch --stun stun.l.google.com:19302` derrière une box, attendre 2 minutes avant de coller la ligne du pair et de se connecter ; refaire avec une box qui oublie vite les correspondances UDP (certains opérateurs : 10 s) en réglant `NodeConfig::nat_keepalive_interval` plus bas | la connexion aboutit après l'attente ; si elle échoue, l'adresse publique a changé pendant l'attente : baisser l'intervalle |
| Découverte sur le réseau local, Wi-Fi avec isolation des clients | un PC en Wi-Fi sur une box ou un point d'accès, l'autre en Wi-Fi sur le même réseau : `zephyr_probe_server --lan` sur l'un, `zephyr_probe --lan` sur l'autre (pare-feu : UDP 41999 en entrée sur les deux, plus le port du serveur) | `found zephyr_probe_server at ...` puis `RESULT: PASS` ; si l'isolation des clients est active, `no server announced itself on the local network` est le résultat attendu (le broadcast est filtré) |
| Session relayée, Wi-Fi vers 4G | comme le test de migration, avec `zephyr_rendezvous --relay-port 9304` sur le VPS et `--relay VPS:9304 --force-relay` des deux côtés ; couper le Wi-Fi pendant la scène | la scène reprend en quelques secondes (la réinscription auprès du relais est immédiate, avant ce changement elle attendait jusqu'à 10 s) ; `unregistered source` monte sur le relais, puis `registered` |
| Les deux pairs changent de réseau en même temps | deux téléphones en partage de connexion, chacun passe du Wi-Fi à la 4G pendant une scène ; l'application des deux côtés refait `rendezvous` (même salle, `expected_peer`) puis appelle `Node::probe_path(pair, nouvelle adresse du pair)` | `peer N moved from ... to ...` des deux côtés, la scène reprend ; sans l'appel, rien ne se rétablit seul |
| Chemin avec un MTU plus petit (VPN, PPPoE, 4G) | `zephyr_probe` vers `zephyr_probe_server` à travers un VPN WireGuard (MTU 1420) ou une box en PPPoE (1492), ou en 4G | la ligne `path MTU found: N bytes per datagram` donne un nombre inférieur ou égal à la taille du lien moins 28 octets d'en-têtes IPv4 et UDP (par exemple 1392 pour 1420 ; moins 48 en IPv6), à 8 octets près ; la batterie passe |
| Introduction perdue | pendant le rendez-vous, couper une des deux connexions une seconde juste après l'arrivée du second pair (ou perdre les paquets avec un pare-feu) | la machine qui a raté l'introduction la reçoit à l'inscription suivante (pas d'attente jusqu'au délai) |

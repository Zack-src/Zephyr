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
protocol 1, Ctrl-C to stop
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

Derrière un NAT, redirigez le port TCP **et** le port UDP vers la machine distante. Le test ne fait pas de hole
punching : il suppose qu'un des deux côtés est joignable directement (ou qu'un tunnel/redirection existe). Si seule
la moitié TCP fonctionne, `zephyr_probe --udp` échoue au handshake UDP tandis que `--tcp` passe : c'est le symptôme
d'un port UDP filtré.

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

- IPv4 uniquement, comme la bibliothèque.
- Pas de hole punching : une des deux machines doit être joignable.
- UDP : 60 Kio maximum par message contrôlé (fragmentation), 1400 octets par paquet, pas de découverte du MTU.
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
| débits très bas sur une seule machine | processus épinglé sur un cœur saturé, ou boucle réseau partagée avec un autre test |

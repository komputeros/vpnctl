# Architektura

Jak zbudowany jest vpnctl 0.6.1 i dlaczego działa tak, a nie inaczej. Dla osób, które oceniają bezpieczeństwo, utrzymują serwer albo zmieniają kod.

Uzasadnienia decyzji są w osobnych dokumentach: [logowanie](ADR-001-auth.md), [CA, TOTP i wydania](ADR-002-ca-i-wydania.md), [sieć](ADR-003-siec.md). Tu jest obraz całości.

Spis: [składniki](#składniki-i-granice-zaufania) · [logowanie](#przebieg-logowania) · [certyfikaty](#wydanie-certyfikatu) · [droga pakietu](#droga-pakietu) · [baza](#baza) · [pliki i konta](#pliki-i-konta) · [usługi](#usługi-systemd) · [formaty plików](#polityki-i-ccd) · [tokeny](#tokeny-sesji) · [operacje i naprawa](#operacje-wieloetapowe-i-naprawa) · [wydania](#wydania-i-podpis) · [moduły](#moduły-kodu) · [model zagrożeń](#model-zagrożeń)

## Składniki i granice zaufania

```mermaid
flowchart TB
    subgraph K["Urządzenie użytkownika"]
        C["Klient OpenVPN<br/>profil .ovpn"]
    end
    subgraph S["SERWER"]
        O["OpenVPN<br/>konto vpn-svc"]
        H["vpnctl-auth-helper<br/>konto vpn-svc"]
        A["vpnctl-authd<br/>konto vpn-auth, bez sieci"]
        P[("Polityki, CCD<br/>skróty haseł, TOTP")]
        V["vpnctl<br/>root"]
        D[("Baza vpnctl.db<br/>tylko root")]
        N["nftables<br/>tablica inet vpnctl"]
    end
    subgraph M["MASZYNA CA, wariant osobny"]
        Q["vpnctl-ca<br/>zaszyfrowany klucz CA"]
    end
    ADM["Administrator<br/>SSH i sudo"]
    F["Sieci firmowe, internet"]

    C -- "UDP, TLS" --> O
    O --> H
    H -- "gniazdo Unix" --> A
    A -- "odczyt" --> P
    ADM --> V
    V --> D
    V -- "zapisuje z bazy" --> P
    V -- "zapisuje z bazy" --> N
    V -- "socket zarządzania" --> O
    O -- "tun-vpnctl" --> N
    N --> F
    V <-. "pliki żądania i odpowiedzi<br/>przenosi człowiek" .-> Q
```

| Granica | Zasada |
|---|---|
| Internet → OpenVPN | Bez klucza `tls-crypt-v2` z profilu serwer nie rozpoczyna TLS. Potem wymagany jest certyfikat z naszej CA, ważny i nieodwołany |
| OpenVPN → `vpnctl-authd` | Tylko gniazdo Unix. Demon sprawdza przez `SO_PEERCRED`, że pyta `vpn-svc`. OpenVPN nie czyta haseł ani TOTP |
| `vpnctl-authd` → reszta | Osobne konto, bez sieci (`PrivateNetwork`), bez uprawnień. Czyta polityki, a zapisuje tylko stan TOTP |
| Administrator → vpnctl | Tylko root przez `sudo`. Nie ma panelu WWW ani API sieciowego |
| SERWER ↔ MASZYNA CA | Nie ufają sobie nawzajem. CA sprawdza żądanie i pokazuje je człowiekowi, serwer sprawdza odpowiedź |

Klient niczego o sobie nie rozstrzyga. Metodę logowania, adres i dostępne sieci wyznacza serwer na podstawie certyfikatu.

## Przebieg logowania

```mermaid
sequenceDiagram
    participant K as Klient
    participant O as OpenVPN (vpn-svc)
    participant H as helper (vpn-svc)
    participant A as vpnctl-authd (vpn-auth)
    K->>O: tls-crypt-v2, TLS, certyfikat, login i hasło lub kod
    O->>O: łańcuch CA, daty, przeznaczenie, CRL
    O->>H: plik z danymi, CN i odcisk w środowisku
    H->>A: JSON przez gniazdo Unix
    A->>A: 1. plik CRL istnieje, urządzenie i konto aktywne
    A->>A: 2. odcisk certyfikatu i adres w CCD zgodne z polityką
    A->>A: 3. dokładnie te pola, które przewiduje metoda
    opt metoda z hasłem
        A-->>H: WAIT
        H-->>O: decyzja później, inne sesje działają dalej
        A->>A: 4. scrypt
    end
    opt metoda z TOTP
        A->>A: 5. PAM, kod jednorazowy
    end
    A-->>H: allow true albo false
    H-->>O: wynik
    O-->>K: adres, trasy i DNS z pliku CCD albo AUTH_FAILED
```

- Zgoda powstaje w jednym miejscu kodu, po wszystkich kontrolach. Brak pliku, wyjątek, przekroczony czas i niedziałający demon oznaczają odmowę.
- Demon zapisuje w dzienniku jeden wiersz na decyzję: wynik, kod przyczyny, urządzenie, login z polityki, metodę i czas. Nie zapisuje tego, co wpisał klient. Kody opisuje [rozwiązywanie problemów](PROBLEMY.md#kody-odmowy-logowania).
- Po złym haśle kod TOTP nie jest zużywany.
- Limit nieudanych prób: 3 na urządzenie i 10 na użytkownika w ciągu 30 s.

Przy domyślnym ustawieniu OpenVPN serwer pyta demona ponownie co godzinę, przy odnowieniu kluczy sesji.

## Wydanie certyfikatu

Klucz prywatny klienta powstaje na serwerze, trafia do profilu i znika z serwera. Kod podpisywania i kontroli jest w obu wariantach ten sam.

### Osobna maszyna CA

```mermaid
sequenceDiagram
    actor Adm as Administrator
    participant S as SERWER
    participant C as MASZYNA CA
    Adm->>S: vpnctl add
    S->>S: rezerwacja adresu, nowy klucz i CSR, stan „w trakcie”
    Adm->>S: vpnctl ca export
    S-->>Adm: zadanie.json, bez sekretów
    Adm->>C: przenosi plik
    C->>C: kontrola CSR, nazw i okresu ważności
    C-->>Adm: lista zmian do potwierdzenia
    Adm->>C: hasło CA
    C-->>Adm: odpowiedz.json z certyfikatami i nową CRL
    Adm->>S: vpnctl ca import
    S->>S: odcisk CA, łańcuch, CN, klucz, CRL nie starsza
    S->>S: publikacja CRL, profil .ovpn, włączenie urządzenia
```

### CA na serwerze VPN

```mermaid
sequenceDiagram
    actor Adm as Administrator
    participant S as SERWER
    participant C as CA w /var/lib/vpnctl/ca
    Adm->>S: vpnctl add
    S->>Adm: pytanie o hasło CA
    S->>S: rezerwacja adresu, nowy klucz i CSR
    S->>C: to samo żądanie, w pamięci
    C-->>S: certyfikaty i nowa CRL
    S->>S: te same kontrole i publikacja
    S-->>Adm: ścieżka profilu
```

Hasło CA nie jest zapisywane. Bez niego odebranie dostępu działa od razu, a unieważnienie certyfikatu czeka na podpis.

Parametry: klucze EC P-256, podpisy SHA-256, certyfikat klienta 365 dni (`certificates.days`), serwera 825 dni, CA 3650 dni, CRL 180 dni. Klucz CA szyfruje AES-256 z PBKDF2 (600 000 iteracji).

## Droga pakietu

```mermaid
flowchart TB
    P["Pakiet z tun-vpnctl"] --> S{"Do samego serwera?"}
    S -- tak --> I["INPUT: decyduje zapora administratora, np. ufw"]
    S -- nie --> F["FORWARD: tablica inet vpnctl"]
    F --> K{"Do innego klienta VPN<br/>albo IPv6?"}
    K -- tak --> X["odrzucony"]
    K -- nie --> A{"Adres źródłowy<br/>aktywnego urządzenia?"}
    A -- nie --> X
    A -- tak --> R{"Cel w sieciach urządzenia<br/>albo jego DNS, port 53?"}
    R -- tak --> N["NAT na adres serwera i dalej"]
    R -- nie --> T{"Tryb urządzenia"}
    T -- split --> X
    T -- full --> B{"Sieć prywatna<br/>lub specjalna?"}
    B -- tak --> X
    B -- nie --> N
```

- **Klient `split`** wysyła do tunelu tylko swoje sieci i DNS. Reszta idzie jego zwykłym łączem. Ręcznie dodana trasa nic nie daje, bo pakiet odrzuci serwer.
- **Klient `full`** wysyła do tunelu cały ruch IPv4. IPv6 kieruje do tunelu i odrzuca u siebie.
- Pakiety z zewnątrz trafiają do klienta tylko jako odpowiedź na jego połączenie.
- Adresu źródłowego nie da się podszyć: OpenVPN odrzuca pakiety z adresem innym niż przydzielony urządzeniu.

Wszystko to obowiązuje, gdy bramę prowadzi vpnctl (`nat = on`). Przy `--nat off` zostają tylko trasy po stronie klienta, a dostęp ogranicza zapora administratora. `doctor` nadal sprawdza wtedy przekazywanie, maskaradę i trasy serwera.

Wszystkie ustawienia OpenVPN z uzasadnieniem: [Ustawienia serwera](USTAWIENIA-SERWERA.md).

Tak wygląda tablica dla trzech urządzeń: `split` z siecią A, `full` i `split` z siecią B:

```
table inet vpnctl {
	chain p1 { ip daddr { 10.20.0.0/16 } accept; reject }
	chain p2 { ip daddr { 0.0.0.0/8, 10.0.0.0/8, … } reject; accept }
	chain p3 { ip daddr { 10.30.0.0/16 } accept; reject }
	chain from_vpn {
		oifname "tun-vpnctl" reject
		meta nfproto ipv6 reject
		ip saddr != 10.203.47.0/24 drop
		ip saddr vmap { 10.203.47.10 : jump p1, 10.203.47.11 : jump p2, 10.203.47.12 : jump p3 }
		reject
	}
	…
}
```

To skrót. Pełną treść pokazuje `sudo nft list table inet vpnctl`. Granice bramy i współpracę z ufw i Dockerem opisuje [ADR-003](ADR-003-siec.md).

## Baza

SQLite w `/var/lib/vpnctl/vpnctl.db`. To jedyne źródło prawdy. Pliki polityk, CCD i reguły zapory powstają z niej od nowa, a `vpnctl audit` je porównuje.

```mermaid
erDiagram
    users ||--o{ devices : ma
    devices ||--o{ ip_reservations : "adres teraz i wcześniej"
    devices ||--o{ certificates : "aktywny i odwołane"
    devices |o--o{ ca_requests : "czeka na podpis"
    operations ||--o{ ca_requests : utworzyła
```

| Tabela | Zawartość | Stany |
|---|---|---|
| `users` | Login, opis, wersje konta, hasła i TOTP. Bez skrótów i sekretów | `active`, `disabled`, `removed` |
| `devices` | Nazwa, CN, metoda logowania, wersja | `pending`, `active`, `disabled`, `removed` |
| `ip_reservations` | Kto i kiedy miał adres | `assigned`, `retired`, `released` |
| `certificates` | Numer seryjny, odcisk, terminy | `pending`, `active`, `revocation-pending`, `revoked` |
| `ca_requests` | CSR i cel żądania | `waiting`, `done`, `cancelled` |
| `operations` | Każda zmiana: rodzaj, etap, błąd | `running`, `done`, `failed`, `recovered` |
| `audit` | Kto, kiedy, co i z jakim wynikiem | – |
| `meta` | Numer ostatniej CRL, `ip_forward` sprzed włączenia bramy, czy maskaradę robi cudza zapora, własne ustawienia sieci urządzeń (`traffic:ID`, `routes:ID`, `dns:ID`, `domain:ID`) | – |

Unikalne indeksy pilnują, że login, CN i adres należą naraz do jednego urządzenia, a urządzenie ma najwyżej jeden aktywny certyfikat. Rekordy usunięte zostają jako historia. Format ma numer w `user_version`, obecnie 2.

Osobna CA trzyma swój stan w `state.json` obok klucza: wydane certyfikaty, unieważnienia i numer CRL.

## Pliki i konta

Instalator zakłada dwa konta bez hasła i powłoki. Na `vpn-svc` działa OpenVPN, na `vpn-auth` sprawdzanie logowania. Żadne nie czyta bazy ani kluczy, a `vpn-svc` także haseł i sekretów TOTP. Do tego dochodzi grupa `vpnctl-monitor`, która może czytać wynik kontroli stanu. Najważniejsze prawa są [na liście](WDROZENIE.md#uprawnienia-dla-dociekliwych), a wszystkich pilnuje `audit`.

Pełny spis z opisem każdego pliku: [Co i gdzie powstaje](PLIKI.md). Podział według tego, skąd pochodzą:

| Rodzaj | Pliki | Ręczna zmiana |
|---|---|---|
| Ustawienia | `/etc/vpnctl/vpnctl.conf` | Dozwolona, potem `vpnctl network apply`. Prościej poleceniami |
| Generowane z bazy i ustawień | `/etc/openvpn/server/vpnctl.conf`, `/etc/openvpn/ccd/`, `/etc/openvpn/vpnctl-policy/`, `/etc/vpnctl/network.nft`, `/etc/vpnctl/network.sysctl` | Zostanie nadpisana, a `audit` ją zgłosi |
| Dane nie do odtworzenia | Baza, `/etc/openvpn/private`, `/var/lib/vpn-auth`, katalog CA | Nigdy. Muszą być w [kopii zapasowej](WDROZENIE.md#kopia-zapasowa) |
| Tymczasowe | `/run/vpnctl/export`, `/run/vpnctl/work`, `/var/lib/vpnctl/pending` | Sprząta je vpnctl |
| Program | `/opt/vpnctl/releases/WERSJA`, dowiązania `current` i `previous` | Zmienia je tylko `install.py` |

Każdy plik jest podmieniany w całości (zapis obok, `fsync`, zmiana nazwy), więc nikt nie zobaczy go w połowie.

## Usługi systemd

| Jednostka | Kiedy działa | Do czego służy |
|---|---|---|
| `openvpn-server@vpnctl.service` | Stale | Serwer OpenVPN z pakietu dystrybucji. Dodatek vpnctl czeka na certyfikat serwera i podnosi limit procesów |
| `vpnctl-authd.socket` | Stale | Gniazdo `/run/vpnctl-auth/authd.sock`, dostępne tylko dla `vpn-svc` |
| `vpnctl-authd.service` | Od pierwszego logowania | Decyzje o dopuszczeniu |
| `vpnctl-network.service` | Tylko przy `nat = on` | Ładuje reguły, potem włącza przekazywanie. Wraca po przeładowaniu `nftables.service` |
| `vpnctl-monitor.timer` | Co 15 min | Kontrola terminów i usług. Problem kończy usługę błędem |
| `vpnctl-export-clean.timer` | Co 5 min | Usuwa profile po 30 minutach i niepotwierdzone TOTP po 7 dniach |

## Polityki i CCD

vpnctl zapisuje, a `vpnctl-authd` czyta trzy rodzaje plików JSON. Przykład urządzenia, `/etc/openvpn/vpnctl-policy/devices/anna-laptop.json`:

```json
{"schema": 1, "cn": "anna-laptop", "user_id": "u1", "mode": "cert-pass-totp",
 "sha256": "odcisk certyfikatu", "ip": "10.203.47.10", "netmask": "255.255.255.0",
 "enabled": true, "version": 1}
```

- `users/u1.json`: login, czy konto jest aktywne, wersje konta, hasła i TOTP.
- `settings.json`: ważność tokenu sesji w sekundach.

Plik CCD `/etc/openvpn/ccd/anna-laptop` podaje stały adres i ustawienia sieci. Pierwszy wiersz musi zgadzać się z polityką, a w kolejnych demon dopuszcza tylko opcje wysyłane do klienta:

```
ifconfig-push 10.203.47.10 255.255.255.0
push-remove "route 10.20.0.0 255.255.0.0"
push "route 10.20.5.0 255.255.255.0"
push "dhcp-option DNS 10.20.5.53"
```

`push-remove` pojawia się, gdy urządzenie nie ma mieć którejś ze wspólnych sieci. Dzięki temu zmiana jednego urządzenia nie wymaga restartu serwera ani nowego profilu.

Hasła: `/var/lib/vpn-auth/passwords/u1`, skrót scrypt (N=2^15, r=8, p=3). TOTP: `/var/lib/vpn-auth/totp/u1`, format `libpam-google-authenticator`, bez kodów ratunkowych.

## Tokeny sesji

Po zalogowaniu hasłem lub kodem klient dostaje token i przez 8 godzin nie jest pytany ponownie. Token niczego nie zastępuje: przy każdym odnowieniu kluczy demon sprawdza politykę od nowa.

Token jest związany z urządzeniem, odciskiem certyfikatu, metodą i wersjami konta, hasła oraz TOTP. Zmiana dowolnej z nich go unieważnia. Tokeny są w pamięci demona i OpenVPN, więc restart jednego z nich wymaga ponownego logowania. Szczegóły i pomiary: [ADR-001](ADR-001-auth.md#ważność-tokenu).

## Operacje wieloetapowe i naprawa

Każda zmiana ma wpis w `operations` i działa pod jedną blokadą `/run/vpnctl/lock`, więc dwa polecenia nigdy się nie mieszają. Kolejność etapów wynika z dwóch zasad:

- **Odbieranie dostępu zaczyna się od odmowy.** Najpierw plik polityki z `enabled: false`, potem rozłączenie sesji, zapora, baza i unieważnienie.
- **Przyznawanie dostępu kończy się zgodą.** Najpierw zapora i dane logowania, a plik z `enabled: true` na końcu.

Dlatego przerwanie w dowolnej chwili (brak prądu, `kill -9`) zostawia co najwyżej mniej dostępu, nigdy więcej.

```mermaid
stateDiagram-v2
    [*] --> running
    running --> done : wszystkie etapy
    running --> failed : błąd lub stan częściowy
    running --> running : proces zabity
    failed --> recovered : vpnctl recover
    running --> recovered : vpnctl recover
```

`vpnctl audit` pokazuje niedokończoną operację razem z poleceniem naprawy. `recover` nigdy nie przywraca dostępu:

| Przerwana operacja | Co robi `recover` |
|---|---|
| `add` przed wydaniem certyfikatu | Usuwa urządzenie, zwalnia adres, usuwa nowe konto |
| `rekey`, `auth set`, `renew` | Anuluje żądanie. Podaje polecenie do powtórzenia |
| Blokada, odblokowanie | Zostawia zablokowane |
| Usunięcie | Kończy usuwanie urządzenia. Przy koncie podaje polecenie do powtórzenia |
| Hasło, TOTP | Zwiększa wersje, więc stare sesje i tokeny tracą ważność |
| Sieć | Doprowadza pliki i zaporę do zapisanych ustawień |
| Import z CA | Podaje, co powtórzyć. Import tego samego pliku jest bezpieczny |

Kod 6 oznacza stan, który trzeba dokończyć. Przykład: polityka już blokuje, ale nie udało się potwierdzić rozłączenia sesji.

## Wydania i podpis

```mermaid
flowchart TB
    G["Commit w Git"] -->|make release| T["vpnctl-WERSJA.tar.gz i .sig<br/>klucz Ed25519 z hasłem"]
    T --> V{"Podpis zgodny z<br/>/etc/vpnctl/release.pub?"}
    V -- nie --> X["Nic się nie zmienia"]
    V -- tak --> M["Próba migracji na kopii bazy"]
    M --> R["/opt/vpnctl/releases/WERSJA"]
    R --> C["Przełączenie current"]
    C --> D{"vpnctl doctor"}
    D -- dobrze --> OK["Koniec, poprzednia wersja zostaje"]
    D -- problem --> B["Powrót do poprzedniej"]
```

- Podpis sprawdza zainstalowany, już zaufany program, przed rozpakowaniem paczki.
- Wycofanie zmienia program, nigdy dane. Starsza baza mogłaby przywrócić odebrany dostęp.
- Przed zmianą powstaje kopia bazy w `/var/lib/vpnctl/backup`, zostaje pięć ostatnich. Program sam ich nie przywraca.

Polecenia: [aktualizacja i wycofanie](WDROZENIE.md#aktualizacja).

## Moduły kodu

Python 3 z samą biblioteką standardową. Kryptografię wykonują `openssl` i `openvpn`.

| Plik | Odpowiada za |
|---|---|
| `src/vpnctl/cli.py` | Polecenia, pytania na terminalu, wydruki i JSON |
| `src/vpnctl/menu.py` | Menu. Składa te same polecenia, nie ma własnej logiki |
| `src/vpnctl/operations.py` | Wszystkie zmiany: kolejność etapów, blokada, `recover` |
| `src/vpnctl/registry.py` | Baza, migracje, dziennik |
| `src/vpnctl/ca.py` | CA w obu wariantach i program `vpnctl-ca` |
| `src/vpnctl/pki.py` | Wywołania `openssl`: klucze, CSR, kontrola certyfikatów i CRL |
| `src/vpnctl/policy.py` | Pliki polityk i CCD |
| `src/vpnctl/network.py` | Ustawienia sieci, reguły nftables, wykrywanie cudzych zapór |
| `src/vpnctl/profiles.py` | Profil `.ovpn` i konfiguracja serwera |
| `src/vpnctl/credentials.py` | Hasła, TOTP, kody QR |
| `src/vpnctl/ipam.py` | Przydział adresów |
| `src/vpnctl/sessions.py` | Sesje przez socket zarządzania OpenVPN |
| `src/vpnctl/audit.py`, `monitor.py` | Zgodność i stan |
| `src/vpnctl/config.py`, `setup.py` | Ustawienia, bezpieczny zapis plików, pierwsze przygotowanie |
| `runtime/vpnctl_authd.py`, `runtime/vpnctl-auth-helper` | Logowanie. Nie importują reszty programu |
| `install.py` | Kontrola, instalacja, aktualizacja, wycofanie |
| `lab/`, `tests/unit/` | Testy, zobacz [rozwój i testy](ROZWOJ.md) |

## Model zagrożeń

| Zagrożenie | Co się stanie |
|---|---|
| Ktoś przechwycił plik profilu | Przy `cert` ma pełny dostęp. Przy pozostałych metodach potrzebuje jeszcze hasła, kodu albo obu |
| Skradziony, odblokowany laptop | Dostęp do czasu blokady. `rekey --lost` albo `device disable` odbiera go od razu |
| Zgadywanie haseł i kodów | Potrzebny jest już ważny certyfikat, a próby są ograniczone |
| Podsłuch w sieci | Ruch jest szyfrowany, a klient sprawdza certyfikat i nazwę serwera |
| Klient dopisuje sobie trasy | Zapora odrzuca wszystko poza sieciami jego urządzenia |
| Klient atakuje innego klienta | Ruch między klientami jest odrzucany |
| Błąd w procesie OpenVPN | Konto `vpn-svc` nie czyta haseł, sekretów TOTP, bazy ani kluczy CA |
| Podmieniona paczka aktualizacji | Odrzucona, bo podpis się nie zgadza |
| Podmieniona lub stara odpowiedź CA | Odrzucona przy imporcie |
| Przejęty root serwera, osobna CA | Napastnik kontroluje ten serwer i dane na nim. Nie wystawi certyfikatów, które przeżyją jego odbudowę, o ile nikt nie podpisze mu podsuniętego żądania |
| Przejęty root serwera, CA na serwerze | Klucz CA uznaj za przejęty. Potrzebna nowa CA i nowe profile |

**Przed czym vpnctl nie chroni:**

- przed złośliwym programem na urządzeniu użytkownika z aktywnym połączeniem,
- przed użytkownikiem, który sam przekaże profil, hasło i kod,
- przed atakiem DDoS na łącze lub port serwera,
- przed wyciekiem ruchu po rozłączeniu VPN i przed obcą siecią lokalną w trybie `full`,
- przed administratorem z rootem,
- przed utratą dostępu, gdy nikt nie podpisze nowej CRL w ciągu 180 dni.

Nie ma też wysokiej dostępności: jeden serwer to jeden punkt awarii. Czego jeszcze nie sprawdzono, mówi [stan prac](STATUS.md).

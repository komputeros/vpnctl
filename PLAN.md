# vpnctl — plan implementacji i testów OpenVPN Community

**Dokument roboczy dla agenta implementującego • wersja 1.1 • 24.12.2026**

Zmiany w 1.1 (decyzje użytkownika z 24.12.2026): wsparcie aktualnych wydań Ubuntu i Debiana, laboratorium LXD z osobnymi kontenerami serwera i klientów, jeden końcowy test klienta na hoście, doprecyzowany zakres odbioru L2.

Docelowy plik na hoście to `/home/havoc/src/openvpn-scripts/PLAN.md`. Wszystkie ścieżki względne w tym dokumencie odnoszą się do katalogu projektu. Dokument opisuje zadania do wykonania. Nie stanowi potwierdzenia konfiguracji hosta ani wyników testów.

## 1. Cel i granice zmian

Zbuduj przenośne narzędzie administratora systemów Ubuntu i Debian do zarządzania klientami OpenVPN Community Edition. Administrator uruchamia `vpnctl` na serwerze po przeniesieniu tam wersji instalacyjnej. Do normalnego działania serwera nie może być potrzebny host programisty, jego katalog domowy, menedżer LXC ani repozytorium. Klient korzysta ze standardowej aplikacji OpenVPN i jednego pliku .ovpn. Nie instaluj agentów na urządzeniach użytkowników.

| Miejsce | Rola | Co wolno zmieniać w fazie laboratoryjnej |
|---|---|---|
| Host Linux użytkownika | Kod źródłowy, Git, sterowanie labem, testowa CA poza repozytorium. Klient OpenVPN tylko w jednym teście końcowym | Projekt, własne tymczasowe zasoby testowe. Zachowaj istniejący routing, DNS, WireGuard i firewall. |
| Nowy, nieuprzywilejowany kontener LXD serwera (Ubuntu lub Debian) | Serwer OpenVPN, zainstalowany vpnctl, PAM, CCD, testowe dane | Pakiety, konfiguracja i usługi wewnątrz tego kontenera. |
| Osobne, nieuprzywilejowane kontenery LXD klientów, co najmniej dwa | Rzeczywisty klient OpenVPN z pakietu dystrybucji | Pakiety, testowe profile i sesje wewnątrz tych kontenerów. |
| Klient Windows, Android, iOS | Późniejsze testy zgodności OpenVPN Connect | Tylko profile testowe. Wynik Linuksa nie potwierdza zgodności aplikacji mobilnych. |
| Docelowy serwer Ubuntu lub Debian z działającym WireGuard i NAT | Późniejsze osobne wdrożenie wydania | W bieżącej fazie bez zmian. Nie kopiuj tam danych labu. |

### Wymagania użytkownika

- Każde urządzenie ma własny certyfikat, klucz prywatny, stały adres tunelu i jedną z czterech polityk. Nigdy nie wystawiaj profilu bez certyfikatu.
- Jeden użytkownik może mieć wiele urządzeń. Hasło i sekret TOTP są wspólne dla urządzeń tego użytkownika, które wymagają danego składnika. Każde urządzenie można zablokować osobno.
- Przy tworzeniu klienta adres wskazuje administrator albo narzędzie rezerwuje wolny adres na stałe. Zachowuj adres podczas odnowienia, wymiany klucza, zmiany polityki, blokowania i restartu.
- Obsłuż dodawanie, usuwanie, listowanie, odnowienie, unieważnienie, reset hasła i TOTP, rozłączanie, audyt oraz kontrolę ważności. Zapewnij CLI i menu po polsku.
- Brak kont powłoki dla pracowników. Bez panelu WWW, dodatkowego publicznego API, Dockera, sieciowej bazy danych i własnych usług na urządzeniach końcowych.
- Reguł dostępu do firmowego LAN i NAT administrator pilnuje oddzielnie, **chyba że jawnie włączy bramę vpnctl** (decyzja z 25.12.2026, [ADR-003](docs/ADR-003-siec.md)). Brama używa tylko własnej tablicy nftables `inet vpnctl` i własnych plików, jest odwracalna i nie zmienia cudzych reguł. Stałe IP mają być użyteczne przy filtrowaniu w FORWARD przed SNAT.
- Priorytetem jest bezpieczeństwo. Brak danych, awaria autoryzacji lub niespójny stan nie może skutkować dopuszczeniem klienta w słabszym trybie.

### Wspierane systemy

Serwer: aktualne wydania Ubuntu LTS i aktualny stabilny Debian. W dniu tej zmiany są to Ubuntu 24.04 i 26.04 oraz Debian 13. Podstawowa iteracja przebiega na Ubuntu 24.04, a każdy etap przed uznaniem za przenośny powtórz na pozostałych. Różnice wersji OpenVPN, PAM, Pythona, systemd i AppArmor wykrywaj podczas działania i zapisuj w docs/STATUS.md. Nie zakładaj ich na podstawie nazwy dystrybucji.

### Propozycje wymagające potwierdzenia testami

Preferuj jeden port UDP, jedną instancję i wspólną podsieć. Pierwszą decyzję o architekturze podejmij po rzeczywistym teście czterech polityk. Proponowane wartości laboratoryjne to Ubuntu 24.04 LTS jako system podstawowej iteracji, UDP 1194, IPv4 10.203.47.0/24, serwer .1, przydziały .10–.250, certyfikat na 365 dni, eksport przez 30 minut. Zweryfikuj kolizje i dostępność pakietów przed użyciem. Nie przenoś tych wartości automatycznie do produkcji. Nie zakładaj nazwy interfejsu LAN ani wersji środowiska użytkownika.

## 2. Instrukcja rozpoczęcia dla agenta

1. Przeczytaj ten plan, obowiązujące AGENTS.md i istniejące pliki projektu. Potwierdź host, właściciela, ścieżkę i stan Git. Nie usuwaj istniejących zmian. Jeśli projekt nie istnieje, utwórz go jako użytkownik havoc wyłącznie na właściwym hoście. Nie twórz imitacji katalogu użytkownika w obcej maszynie.
2. Przygotuj `docs/STATUS.md` z datą, wersjami, identyfikatorem zmiany, ostatnim zaliczonym etapem, blokerami i następnym testem. Prowadź tabelę wyników z rozdziału 11. Każdy etap zakończ dowodem wykonania i aktualizacją statusu.
3. Zacznij od testu OpenVPN z rzeczywistym klientem. Budowa menu, instalatora produkcyjnego i raportów ma sens po rozstrzygnięciu sposobu autoryzacji.
4. Prace nad kodem prowadź w repozytorium hosta. Zmiany w LXC odtwarzaj przez ponowne wdrożenie artefaktu. Każdą doraźną poprawkę w kontenerze odtwórz w źródłach i potwierdź na czystej instalacji.
5. Oznaczaj polecenia w instrukcjach i raportach jako HOST, LXC lub CA. Nie uruchamiaj kodu z zapisywalnego przez użytkownika drzewa źródeł jako root w systemie docelowym. Używaj zainstalowanych, zweryfikowanych plików należących do roota.
6. Jeśli krok wymaga niedostępnego hosta, zależności albo uprawnień, opisz dokładnie ograniczenie. Kontynuuj niezależne testy. Nie oznaczaj testu pominiętego jako wykonanego.

## 3. Etap L0 — rozpoznanie hosta i budowa laboratorium

### 3.1. HOST — odczyt stanu początkowego

Uruchom jako użytkownik hosta. Zapisz tylko potrzebne, zanonimizowane informacje w raporcie. Surowe wyniki przechowuj tymczasowo poza Git, z prawami 0600.

```bash
hostname
id
cat /etc/os-release
uname -r
cd /home/havoc/src/openvpn-scripts
pwd -P
git status --short --branch
for tool in incus lxc lxc-start lxc-create lxc-ls pct openvpn ip nft wg; do
    command -v "$tool" || true
done
ip -brief address
ip -4 route show table all
ip -6 route show table all
ip rule show
test -c /dev/net/tun && ls -l /dev/net/tun
readlink -f /etc/resolv.conf
```

Jeśli katalog nie jest repozytorium, odnotuj to. Sprawdź również aktywne połączenie administracyjne, DNS, porty, istniejące kontenery, mosty i wolne zasoby. Nie zbieraj prywatnych kluczy, pełnych konfiguracji WG ani zmiennych środowiska. Zapisz trasę do adresu administratora i do planowanego IP kontenera. Powtórz po testach.

### 3.2. Wybierz właściwy menedżer

Na hoście użytkownika wybrano LXD (sprawdzone 24.12.2026, działa bez sudo). Tabela służy innym hostom.

| Wykryte narzędzia | Odczyt konfiguracji | Sposób pracy |
|---|---|---|
| Incus | `incus remote list`, `incus list`, `incus network list`, `incus profile show default` | `incus launch`, `incus exec`, `incus file push/pull` |
| LXD | `lxc remote list`, `lxc list`, `lxc network list`, `lxc profile show default` | `lxc launch`, `lxc exec`, `lxc file push/pull` |
| Klasyczny LXC | `lxc-ls --fancy`, `lxc-checkconfig`, dostępne szablony i mapy UID/GID | Narzędzia `lxc-create`, `lxc-start`, `lxc-attach` i kopiowanie do kontenera zgodnie z konfiguracją hosta |
| Proxmox lub kilka menedżerów | Zweryfikuj lokalny węzeł, pule, sieć i wolny identyfikator | Nie zgaduj węzła ani VMID. Korzystaj z istniejącego lokalnego mechanizmu. |

Upewnij się, że wybrany kontekst jest lokalny. Nie inicjalizuj automatycznie LXD ani Incus, nie zmieniaj profilu domyślnego i nie dołączaj użytkownika do grup administracyjnych. Nie otwieraj API zarządzania. Dostęp do menedżera kontenerów traktuj jak dostęp administracyjny do hosta.

### 3.3. Zasoby testowe

- Unikalny identyfikator labu i nazwy `vpnctl-lab-<id>-srv`, `vpnctl-lab-<id>-c1`, `vpnctl-lab-<id>-c2`. Każdy kontener ma oznaczenie właściciela. Sprawdź, czy nazwy nie istnieją. Zachowaj identyfikator i powiązanie z tym uruchomieniem poza Git. Ponowne wykorzystanie wymaga zgodności identyfikatora i oznaczenia właściciela.
- Użyj dostępnego zaufanego obrazu Ubuntu lub Debiana zgodnego z wersją docelową. Preferuj istniejący prywatny most osiągalny z hosta. Nie podłączaj serwera do publicznego interfejsu i nie twórz przekierowań WAN. Ogranicz ruch testowy do kontenerów labu. Sprawdź również IPv6.
- Proponowane zasoby początkowe to 1–2 vCPU i 1 GiB RAM na kontener. Unikaj pełnych ponownych instalacji przy każdej iteracji. Jeśli backend obsługuje migawki, wykonaj migawkę po instalacji pakietów, przed utworzeniem jakichkolwiek sekretów.
- Każdy kontener, serwera i klienta, musi móc otworzyć /dev/net/tun i utworzyć interfejs we własnej przestrzeni sieciowej. Jeśli TUN nie działa, ustal czy problemem jest urządzenie, cgroup, AppArmor, mapowanie UID lub uprawnienia. Udostępnij wyłącznie wymagane urządzenie konkretnej instancji. Nie ustawiaj privileged, nesting, unconfined ani globalnego dostępu do urządzeń. Nie zmieniaj czasu wspólnego jądra.
- Nie montuj katalogu domowego, repozytorium, socketu menedżera ani kluczy SSH hosta w LXC. Do kopiowania użyj mechanizmu menedżera. Sprawdź, że adres transportowy serwera jest osiągalny z kontenerów klientów przed zestawieniem VPN i pozostaje osiągalny po połączeniu.

### 3.4. LXC — przygotowanie i kontrola

Po potwierdzeniu tożsamości kontenerów wykonaj w kontenerze serwera poniższe kontrole. W kontenerach klientów sprawdź TUN i wersję OpenVPN. W przypadku innej wersji Ubuntu lub Debiana dostosuj pakiety, zapisując decyzję.

```bash
cat /etc/os-release
systemd-detect-virt
ip -brief address
ip route
test -c /dev/net/tun
ip tuntap add dev vpnprobe0 mode tun && ip tuntap del dev vpnprobe0 mode tun
apt-get update
apt-cache policy openvpn easy-rsa libpam-google-authenticator libpam-pwdfile python3-pam
apt-get install --no-install-recommends openvpn easy-rsa openssl python3 libpam-google-authenticator libqrencode4
openvpn --version
dpkg-query -W openvpn easy-rsa openssl libpam-google-authenticator
dpkg -L openvpn | grep -E 'auth-pam|openvpn-server@'
systemctl cat openvpn-server@.service
```

Sprawdź wersje PAM, ścieżki modułów, ograniczenia systemd, dostępność algorytmów, wariant DCO, czas UTC na hoście i w kontenerze. Dodatkowe pakiety instaluj dopiero po wyborze wariantu autoryzacji. Nie zakładaj, że moduł obecny w jednej wersji Ubuntu jest utrzymywany i dostępny w każdej innej ani w Debianie.

**Odbiór L0.** Kontenery serwera i klientów działają, klienci widzą adres transportowy serwera, utworzenie i usunięcie testowego TUN działa w każdym z nich, wersje są zapisane. Istniejące VPN i trasa do administratora pozostają bez zmian.

## 4. Etap L1 — najpierw prawdziwy tunel

Utwórz jednorazową PKI laboratoryjną wyłącznie dla tej serii testów. Użyj odrębnych ról certyfikatów serwera i klienta, sprawdź EKU i łańcuch. Przechowuj klucz testowej CA poza usługą OpenVPN. Wygeneruj ważną, początkowo pustą CRL. Skonfiguruj tls-crypt-v2 z osobnym kluczem klienta. Nie wysyłaj serwerowego klucza tls-crypt-v2 do klienta.

Fragment do złożenia pełnej konfiguracji po wykryciu wersji i ścieżek. To nie jest kompletny plik uruchomieniowy.

```ini
proto udp4
dev tun-vpnlab
topology subnet
server 10.203.47.0 255.255.255.0 nopool
verify-client-cert require
remote-cert-tls client
client-config-dir /etc/openvpn/ccd
ccd-exclusive
crl-verify /etc/openvpn/certificates/crl.pem
user vpn-svc
group vpn-svc
persist-key
persist-tun
```

Uzupełnij local, port, ca, cert, key, dh, parametry TLS, tls-crypt-v2, status, logowanie i ścieżki runtime. Wybierz aktualnie wspierane AEAD, minimum TLS 1.2 i wyłącz kompresję. Zweryfikuj zgodność z daną wersją serwera i klienta. Nie włączaj duplicate-cn, username-as-common-name, client-to-client, dynamicznej puli ani CCD DEFAULT. Nie wysyłaj klientowi redirect-gateway, DNS ani tras firmowych. Przykład CCD dla laboratoryjnego CN lab-alfa-laptop to pojedyncza dyrektywa `ifconfig-push 10.203.47.10 255.255.255.0`.

### LXC — rzeczywisty klient w osobnym kontenerze

1. Prześlij pojedynczy testowy profil do prywatnego katalogu runtime w kontenerze klienta. Plik powinien zawierać remote z adresem kontenera serwera, remote-cert-tls server, verify-x509-name z oczekiwaną nazwą serwera, ca, cert, key oraz tls-crypt-v2 klienta. Zabroń zewnętrznych skryptów, pluginów i dołączanych konfiguracji w profilu.
2. Uruchom w kontenerze standardowego klienta OpenVPN. Kontroluj jego PID i czas trwania. Nie wywołuj killall. Sieć, trasy i usługi hosta pozostają poza testem.
3. Potwierdź jednocześnie zakończoną negocjację TLS, oczekiwany CN i IP w statusie serwera, adres klienta w jego kontenerze i odpowiedź z adresu tunelu serwera. Użyj `ping -I <interfejs_testowy> -c 3 10.203.47.1`. Sam ping do adresu transportowego serwera nie potwierdza działania VPN.
4. Zamknij tylko własny proces. Sprawdź zniknięcie testowego TUN i plików tymczasowych. Połącz ponownie i sprawdź ten sam IP. Zapisz czas pełnego cyklu.

### HOST — jeden test końcowy

Klient na hoście wymaga roota, dlatego nie należy do automatycznych testów. Wykonaj go raz, po I4, z gotowym wydaniem. Test uruchamia użytkownik przez sudo według instrukcji z docs/. Przed uruchomieniem sprawdź dyrektywy profilu, kolizje podsieci i TUN, a w profilu użyj route-nopull. Porównaj trasy, DNS i WireGuard hosta przed testem i po nim.

**Odbiór L1.** Uruchamiane jednym poleceniem co najmniej dwa poprawne zestawienia tunelu między kontenerami z tym samym IP oraz kontrolowana odmowa dla nieznanego urządzenia. Test powtórzony na wszystkich wspieranych systemach. Test nie modyfikuje produkcyjnych usług.

## 5. Etap L2 — decyzja o mechanizmie autoryzacji

**Wynik (24.12.2026):** L2 zaliczony na Ubuntu 24.04, Ubuntu 26.04 i Debianie 13. Jedna instancja wystarcza. Obowiązuje [ADR-001](docs/ADR-001-auth.md): helper `auth-user-pass-verify`, osobny demon `vpnctl-authd`, hasła scrypt z biblioteki standardowej, TOTP przez dedykowaną usługę PAM i `auth-gen-token` z `external-auth`. Gdzie dalszy tekst opisuje warianty do sprawdzenia, rozstrzyga ADR.

To najważniejszy eksperyment przed budową pełnego CLI. Wygeneruj cztery urządzenia i co najmniej dwóch użytkowników. Przypisz dwa różne tryby urządzeniom jednego właściciela. Wszystkie profile zawierają indywidualny certyfikat i klucz. Hasło oznacza hasło VPN sprawdzane na serwerze. Hasło szyfrujące klucz PEM jest osobną opcją lokalną. Tryb cert ma działać bez jakiegokolwiek pytania o hasło.

| Tryb | Wejście klienta | Wymagana decyzja serwera |
|---|---|---|
| cert | Brak auth-user-pass i static-challenge | Ważny i aktywny certyfikat przypisany do urządzenia w tym trybie |
| cert-pass | Login właściciela i hasło przez auth-user-pass | Certyfikat, zgodność właściciela, prawidłowe hasło |
| cert-totp | Login i bieżący TOTP w polu hasła, bez zapamiętywania | Certyfikat, właściciel i poprawny jednorazowy kod |
| cert-pass-totp | Login, hasło i osobny kod przez static-challenge z ukrytym wpisywaniem | Certyfikat, właściciel i niezależna weryfikacja obu danych |

### 5.1. Kolejność decyzji

1. OpenVPN wymaga zaufanego, ważnego certyfikatu klienta o prawidłowym przeznaczeniu. Sprawdź CRL i poprawne działanie tls-crypt-v2. Własny kod nie zastępuje walidacji X.509.
2. Z danych przekazanych przez OpenVPN po stronie serwera pobierz tożsamość certyfikatu końcowego. W laboratorium sprawdź dostępność common_name, tls_digest_sha256_0 i tls_serial_hex_0 w konkretnym punkcie wywołania. Nie zakładaj ich obecności w każdej fazie. Raportuj obecność i typ, nigdy całe środowisko procesu. Jeśli dane dostępne są w różnych fazach, zaprojektuj sprawdzanie ich w odpowiednich punktach i wyklucz pomieszanie sesji.
3. Połącz zweryfikowany odcisk certyfikatu z urządzeniem, oczekiwanym CN, właścicielem, adresem i bieżącą polityką. Numer seryjny jest unikalny w obrębie wystawcy. Nie używaj samego CN jako dowodu, że konkretna wersja certyfikatu nadal jest aktywna.
4. Odmów przy braku aktywnej polityki, niezgodnym CN, zablokowanym użytkowniku, niespójnej wersji konfiguracji, niewłaściwym certyfikacie lub uszkodzeniu wymaganych danych. Błąd ma zakończyć próbę. Nie próbuj kolejnego słabszego wariantu.
5. Oczekiwany login pochodzi z powiązania urządzenia. Login przekazany przez klienta nie może wskazać innego konta, pliku, usługi PAM ani klasy dostępu. Przy trybie cert nie wymagaj loginu. Dla pozostałych odrzuć brak lub rozbieżność loginu.
6. Sprawdź wyłącznie wymagane składniki. Dla dwóch pól rozpoznaj format SCRV1 zgodnie z dokumentacją OpenVPN. Wymagaj prawidłowej liczby części, limitów długości i ścisłego dekodowania. Jeśli dekodowanie robi wtyczka, nie powtarzaj go. Odrzuć dane niejednoznaczne, błędnie zakodowane i puste. Nie zapisuj danych przed ani po dekodowaniu.
7. Zweryfikuj istnienie i spójność CCD przed dopuszczeniem ruchu. Przy każdym nowym połączeniu sprawdzaj status użytkownika, urządzenia i certyfikatu również w razie późniejszego wprowadzenia tokenów sesyjnych.

### 5.2. Prototyp dla jednej instancji

- Dokumentacja OpenVPN opisuje auth-user-pass-optional jako przekazanie pustych danych do modułu lub skryptu. W przejrzanym kodzie standardowej wtyczki auth-pam znajduje się warunek niepustej nazwy użytkownika. Zweryfikuj wersję pakietu dystrybucji. Samo ustawienie tej opcji z auth-pam nie rozwiązuje automatycznie czterech trybów.
- Najpierw wykonaj test diagnostyczny na syntetycznych kontach. Sprawdź, czy dana wersja wywołuje kontrolę dla cert bez danych i dla trzech pozostałych profili. Nie zostawiaj ścieżki diagnostycznej akceptującej niezweryfikowane dane. Nie stosuj fikcyjnego wspólnego hasła ani globalnego nullok.
- Kandydat do eksperymentu to ograniczony program wybierający politykę przez auth-user-pass-verify z via-file i prywatnym tmp-dir w /run. Użyj script-security 2 wyłącznie jeśli wybrana metoda tego wymaga. Sprawdź właściciela i tryb plików oraz sprzątanie przy timeout. Nigdy nie używaj via-env do przekazywania hasła. Potwierdź zachowanie przy braku danych, limity pól, czas wywołania i wpływ na inne sesje.
- Osobno rozstrzygnij dostęp do PAM po obniżeniu uprawnień. Skrypt wywołany jako vpn-svc sam nie otrzymuje praw dedykowanego użytkownika vpn-auth. Nie dawaj mu sudo, prawa odczytu wszystkich sekretów ani roota. Oceń minimalny lokalny proces uwierzytelniający uruchamiany przez systemd z gniazdem Unix i sprawdzaniem SO_PEERCRED, jeśli wymagany jest rozdział uprawnień. Ogranicz go do walidacji, bez komend administracyjnych i portów TCP. Porównaj z gotowymi modułami i kosztami utrzymania. Opisz decyzję w docs/ADR-001-auth.md przed wdrożeniem pełnego wariantu.
- Jeśli jedna instancja wymaga nieakceptowalnych uprawnień albo nie obsługuje wszystkich klientów, pokaż wyniki i wariant rozdzielenia instancji. Osobne instancje wymagają rozłącznych pul, portów i sprawdzania przynależności certyfikatu do polityki na każdej z nich. Nie wolno dopuścić do logowania przez słabszą instancję. Zmiana modelu wpływa na stałość IP, dlatego wymaga uzgodnienia z użytkownikiem. Nie obniżaj wymagań dla obejścia problemu.

### 5.3. Hasła, TOTP i sesje

- Dedykowana konfiguracja PAM wyłącznie dla VPN. Nie zmieniaj common-auth, SSH, sudo, login ani /etc/shadow. Sprawdź działanie części auth i account dla wirtualnych użytkowników bez wpisów w passwd. Nie uzależniaj dostępu od przypadkowego istnienia lokalnego użytkownika o tej samej nazwie.
- Sprawdź dostępność i stan utrzymania libpam-pwdfile oraz obsługiwane formaty hashy w systemie docelowym. Przetestuj nowoczesny format z solą, odrzucanie nieobsługiwanych formatów oraz długie hasła. Jeśli moduł jest nieodpowiedni, oceń gotową bibliotekę Argon2id w odizolowanym weryfikatorze. Nie twórz własnych funkcji kryptograficznych. Udokumentuj parametry i zmierz koszt przy limicie pamięci kontenera.
- Hasła wprowadzaj przez ukryty odczyt z terminala albo dedykowany deskryptor. Nie przekazuj ich w argumentach, zmiennych środowiska, logach lub JSON. Ogranicz próby dla użytkownika i urządzenia, także w trybie cert-pass. Zapewnij krótki czas wywołania i kontrolę współbieżności.
- Dla TOTP użyj libpam-google-authenticator i osobnego pliku na niezmienny identyfikator właściciela. Rejestruj sekret jeden raz, lokalnie wyświetl QR na prywatnym terminalu, potwierdź kod z aplikacji i dopiero wtedy aktywuj. Nie wysyłaj sekretu do zewnętrznego generatora QR. Nie przesyłaj go razem z profilem. Nie pokazuj ponownie istniejącego sekretu przy dodaniu urządzenia.
- Proponowane ustawienia testowe to 30 s, 6 cyfr, okno 3, zakaz powtórzeń i 3 próby na 30 s. Testuj równoległe użycie jednego kodu przez dwa urządzenia tego samego użytkownika. Jeśli moduł przyjmuje kody ratunkowe, podejmij i udokumentuj jawną decyzję o ich obsłudze. W pierwszej wersji preferuj wyłączenie i reset przez administratora po potwierdzeniu tożsamości.
- Przy resecie zgubionego telefonu zablokuj użycie starego sekretu i rozłącz powiązane sesje. Nie zmieniaj trybu na cert w oczekiwaniu na nowy TOTP. W przypadku utraty urządzenia z profilem zablokuj także odpowiedni certyfikat.
- Czas ważności tokenu sesji jest ustawieniem konfiguracji (`token_lifetime`). Decyzja użytkownika z 24.12.2026: domyślnie 8 godzin, zmiana poleceniem `vpnctl settings token-lifetime` i w menu, bez edycji plików OpenVPN. Zakres od 5 minut do 168 godzin. Zmiana działa od razu, bez restartu i rozłączania, i obejmuje też wydane wcześniej tokeny: czas liczy się od zalogowania. Skrócenie wymaga potwierdzenia. Tryb cert nie ma składnika do ponownego podania, więc limit go nie dotyczy. Szczegóły: ADR-001.
- (Wykonane w L2 i I2: obowiązuje auth-gen-token z external-auth, patrz ADR-001.) Zacznij bez auth-gen-token. Osobno przetestuj renegocjację, ponowne połączenie po uśpieniu i zmianę sieci. Token wprowadź wyłącznie po udowodnieniu, że blokada, wymiana certyfikatu, reset i zaostrzenie polityki nie dają się ominąć przez wznowienie. Nie wyłączaj renegocjacji jako obejścia. Okres ważności tokenu i maksymalny czas sesji opisuj oddzielnie.

**Odbiór L2.** Pełna macierz 4 × 4 z sekcji 11.1 oraz A01–A07 z rzeczywistym klientem, brak sekretów w logach, osobna walidacja tożsamości i skuteczna odmowa przy awarii. Zapisz wersje i wynik każdego przypadku, także nieudanego. Przed tym etapem nie deklaruj jednej instancji jako rozwiązania zweryfikowanego. Zachowanie przy renegocjacji z TOTP zmierz już w L2, bo wpływa na wybór mechanizmu. Pozostałe testy zaliczaj w etapach podanych w sekcji 11.2, gdy istnieją potrzebne funkcje.

## 6. Etap I1 — struktura projektu i dane

Proponowana organizacja modułów Python 3. Zależności do zarządzania ogranicz do standardowej biblioteki i narzędzi systemowych, a uzasadnione dodatki do PAM i kryptografii opisz z wersjami. Funkcje administracyjne i weryfikację logowania utrzymuj osobno.

| Ścieżka w repozytorium | Zakres |
|---|---|
| README.md, PLAN.md, docs/ | Instalacja, decyzje, wyniki, awarie, odtworzenie i rollback |
| pyproject.toml, src/vpnctl/cli.py, menu.py | CLI, menu, wersja, obsługa błędów i JSON |
| src/vpnctl/config.py, registry.py, migrations/ | Walidacja ustawień, transakcje, wersje schematu |
| src/vpnctl/ipam.py, ccd.py, policy.py | Stałe IP, CCD, generowanie polityk |
| src/vpnctl/pki.py, profiles.py | Adapter Easy-RSA, OpenSSL, tls-crypt-v2, walidacja i eksport |
| src/vpnctl/operations.py, sessions.py, audit.py | Zmiany wieloetapowe, rozłączenia, dziennik i naprawa |
| runtime/ | vpnctl-auth-helper i vpnctl-authd według ADR-001, jednostki systemd i usługa PAM, bez importowania menu lub modułów administracyjnych |
| packaging/, templates/ | Instalator, migracje, przykładowa konfiguracja, jednostki systemd, szablony .ovpn bez danych |
| lab/, tests/unit/, tests/integration/, tests/e2e/ | Sterowanie kontenerami, testy bez roota, integracja systemowa i połączenia klient LXC → serwer LXC |

Dodaj .gitignore dla profili, PKI, sekretów, QR, baz i plików WAL, backupów, stanu labu, prywatnych raportów i katalogów roboczych. Generuj dane syntetyczne poza repozytorium. Przed każdym wydaniem sprawdzaj zawartość archiwum według listy dozwolonych plików. Sam .gitignore nie chroni zawartości archiwum.

### 6.1. Rejestr administracyjny

SQLite na lokalnym systemie plików serwera, domyślnie /var/lib/vpnctl/vpnctl.db. Tylko narzędzie administracyjne modyfikuje rejestr. Easy-RSA prowadzi własny stan PKI. Nie edytuj ręcznie index.txt. Rozbieżności wykrywa audit. Proponowane encje i ograniczenia:

- users — trwałe ID, unikalny znormalizowany login, opis, opcjonalny e-mail, status, wersje danych uwierzytelniania, znaczniki UTC. Bez sekretów.
- devices — trwałe ID, user_id, nazwa, unikalny stabilny CN, polityka ograniczona przez CHECK do czterech wartości, stan i numer wersji. Unikalność pary właściciel i nazwa. Nie odtwarzaj właściciela przez dzielenie CN po myślniku.
- ip_reservations — podsieć, IP w postaci kanonicznej, urządzenie, stan reserved/assigned/retired, daty i operator. Unikalny adres w domenie routingu oraz jeden bieżący przydział na urządzenie. Historię zwolnień zapisuj osobno.
- certificates — device_id, ID wystawcy, serial jako tekst bez utraty precyzji, unikalny odcisk SHA-256, notBefore, notAfter, stan, powód odwołania. Unikalność pary wystawca i serial. Wyznaczaj ważność z certyfikatu.
- operations i audit — identyfikator operacji, wywołujący administrator, cel, faza, wynik, czasy, powód, identyfikator wydania. Nie zapisuj surowych argumentów z sekretami.
- Włącz klucze obce przy każdym otwarciu bazy, wersjonowanie migracji, transakcję BEGIN IMMEDIATE przy przydziałach, limit oczekiwania na blokadę i flock dla zmian obejmujących PKI i pliki. Parametryzuj SQL. Przetestuj rollback migracji na kopii.

### 6.2. Uprawnienia i rozmieszczenie danych

| Zasób | Właściciel i tryb wyjściowy | Kontrola |
|---|---|---|
| /usr/local/sbin/vpnctl i administracyjne moduły | root:root, 0750 dla poleceń, 0640 dla danych | Brak zapisu poza root, kontrolowane sudo, brak importu z katalogu roboczego |
| /etc/vpnctl i konfiguracja administratora | root:root 0700 / 0600 | Tylko administrator |
| /var/lib/vpnctl i SQLite | root:root 0700 / 0600 | Obejmuje pliki pomocnicze SQLite i backupy |
| /etc/openvpn/private | root:root 0700 / 0600 | Klucz serwera i klucz serwerowy tls-crypt-v2 ładowane na starcie |
| /etc/openvpn/ccd i /etc/openvpn/certificates | root:vpn-svc 0750 / 0640 | Odczyt CCD i CRL po obniżeniu praw, bez zapisu |
| /etc/openvpn/vpnctl-policy | root:grupa-czytelników 0750 / 0640 | Tylko niezbędne identyfikatory, odciski, status i wersje |
| /var/lib/vpn-auth/passwords | root:vpn-auth 0750 / 0640 | Weryfikator czyta hashe, zapisuje administrator |
| /var/lib/vpn-auth/totp | vpn-auth:vpn-auth 0700 / 0600 | Moduł TOTP zapisuje stan użycia kodu i prób |
| /run/vpnctl/export | root:root 0700 / 0600 | Eksport chwilowy, kontrolowane wydanie odbiorcy |
| /run/vpnctl/monitor/status.json | root:zabbix 0640 | Odczyt statystyk bez sudo |
| Lokalny socket management | Dostęp root, ograniczenia w konfiguracji i na katalogu | Nigdy publiczny TCP, brak dostępu Zabbixa |

Nazwę grupy czytelników ustal po L2. Oddziel katalogi runtime od prywatnego katalogu administracyjnego 0700. Sprawdź prawa przejścia po wszystkich katalogach przez namei -l, faktyczny odczyt i odmowę zapisu jako poszczególne konta. Odtwarzaj /run przez systemd lub tmpfiles.d. Ustaw umask 077. Zweryfikuj ograniczenia systemd, AppArmor i zachowanie po restarcie. Nie przyznawaj praw 0777 ani ogólnych reguł sudo dla interpretera lub edytora. Nie uruchamiaj usługi z katalogu domowego.

## 7. Etap I2 — implementacja operacji i interfejsu

Wspólna funkcja biznesowa obsługuje menu i argumenty. Polecenia poniżej to projekt interfejsu, jeszcze nie zainstalowane narzędzia. W menu wybór metody jest obowiązkowy. W trybie nieinteraktywnym brak --auth kończy się błędem. Nie wybieraj po cichu cert. Identyfikator urządzenia w przykładach odpowiada CN wyświetlonemu przez add.

```bash
vpnctl doctor
vpnctl add
vpnctl add robert --device laptop --auth cert-pass-totp --ip 10.203.47.10 --days 365
vpnctl add robert --device telefon --auth cert-totp --ip auto
vpnctl add adam --device laptop --auth cert-pass --ip auto
vpnctl add monitoring --device probe --auth cert --ip 10.203.47.60
vpnctl list --json
vpnctl show robert
vpnctl devices robert
vpnctl auth set robert-laptop cert-pass-totp
vpnctl passwd robert
vpnctl mfa status robert
vpnctl mfa reset robert
vpnctl device disable robert-laptop
vpnctl device enable robert-laptop
vpnctl user disable robert
vpnctl user enable robert
vpnctl sessions
vpnctl disconnect robert-laptop
vpnctl expiry --days 30 --json
vpnctl renew robert-laptop --days 365
vpnctl rekey robert-laptop --days 365
vpnctl revoke --serial SERIAL --issuer CA_ID
vpnctl crl update
vpnctl device remove robert-laptop
vpnctl user remove robert
vpnctl ip list
vpnctl ip free
vpnctl ip release 10.203.47.10
vpnctl audit
vpnctl recover --operation OP_ID
vpnctl monitor --json
vpnctl settings show
vpnctl settings token-lifetime 8h
```

Dla zmian dodaj --dry-run, który nie tworzy kluczy, rezerwacji i eksportów. W wyniku JSON rozdziel dane od komunikatów diagnostycznych. Kody wyjścia udokumentuj, np. 0 sukces, 2 dane wejściowe, 3 konflikt, 4 brak praw lub zależności, 5 błąd wykonania, 6 stan wymagający dokończenia. Rozróżnij blokadę konta od blokady urządzenia. Odblokowanie konta nie wznawia niezależnie zablokowanego urządzenia.

### 7.1. Dodanie urządzenia

1. Sprawdź uprawnienia, wersję schematu, stan CA, ważność CRL, dostępność miejsca i poprawność konfiguracji. Waliduj login, nazwę urządzenia i CN ścisłą listą dopuszczonych znaków ASCII. Odrzuć kolizje po normalizacji, ukośniki, znaki kontrolne, wartości specjalne DEFAULT i nazwy zaczynające się od myślnika. Nie używaj nazw jako dowolnych ścieżek.
2. Pobierz blokadę. W transakcji przydziel stały IP z zatwierdzonego zakresu. Wyklucz sieć, broadcast, serwer, wyłączenia administratora, IP zajęte, zarezerwowane i wycofane. Porównaj z istniejącymi CCD. Przy rozbieżności lub braku miejsca odmów. Zapisz pending i numer operacji. Poza transakcją wykonuj potencjalnie długie operacje interaktywne.
3. Dla nowego składnika hasła lub TOTP przeprowadź rejestrację. Przy następnym urządzeniu nie resetuj działającego składnika. Nie modyfikuj innych kont. Przy anulowaniu przerwij operację bez aktywacji.
4. W prywatnym katalogu roboczym wygeneruj klucz i CSR. Podpisz przez adapter CA, sprawdź odcisk, wystawcę, CN, przeznaczenie, prawidłowy klucz publiczny i daty. Wygeneruj opakowany klucz tls-crypt-v2. Używaj list argumentów, ścieżek bezwzględnych do narzędzi, bez shell=True i bez interpolacji powłoki.
5. Przygotuj CCD, politykę oraz profil. Waliduj dozwolone dyrektywy. Profil zawiera dokładnie jeden zestaw ca/cert/key/tls-crypt-v2, nazwę serwera i protokół. Bez prywatnego klucza CA, sekretu TOTP, hasła VPN i klucza serwerowego. Kontrola certyfikatu serwera jest obowiązkowa.
6. Zapisuj do plików tymczasowych w tym samym katalogu docelowym, z kontrolą symlinków, właściciela i trybu. Wykonaj fsync pliku, atomową podmianę i fsync katalogu. Zmiany wielu plików i bazy nie są jedną transakcją. Trzymaj urządzenie zablokowane do zakończenia walidacji. Przy publikacji porównaj wersje, odczytaj wynik i aktywuj politykę jako ostatni krok udostępnienia dostępu.
7. Udostępnij gotowy profil administratorowi dopiero po sukcesie. Zarejestruj wynik i czas usunięcia. Przy awarii zachowaj stan pending lub blocked, zapisz etap do naprawy. Nie zwalniaj adresu, jeśli wystawiono już certyfikat lub opublikowano pliki. Nigdy nie usuwaj po cichu wpisów wystawcy.
8. Przetestuj awarię po każdym etapie. Ponowienie tej samej operacji nie może wygenerować drugiego aktywnego certyfikatu ani przydzielić nowego IP. Polecenie audit wykrywa różnice. Naprawa wymaga wskazania konkretnej operacji i nie może automatycznie przywracać dostępu.

### 7.2. Zmiana i usuwanie

- Zmiana metody logowania zachowuje IP. Przy zmianie wymagań zablokuj nowe sesje, zakończ poprzednie, uzupełnij składniki i przygotuj zgodny profil. Wymuś nową politykę po stronie serwera. Opisz konieczność ponownego importu. Jeśli brakuje klucza prywatnego do ponownego eksportu, użyj rekey.
- Disable najpierw zapisuje trwałą odmowę, następnie rozłącza sesje przez socket lokalny i sprawdza ich brak. W razie awarii socketu blokada nowych połączeń pozostaje. Zgłoś częściowe wykonanie z listą sesji do sprawdzenia. Rozłączenie bez blokady nie oznacza odebrania dostępu.
- Remove blokuje, rozłącza, wycofuje wszystkie wersje certyfikatu danego urządzenia, publikuje CRL, usuwa CCD i eksporty, zachowuje historię i oznacza adres retired. Jeśli CA jest niedostępne, utrzymaj lokalną blokadę i pokaż revocation-pending. Nie raportuj pełnego sukcesu. Nie kasuj wspólnego sekretu innego aktywnego urządzenia.
- ip release dopuszczaj dopiero po sprawdzeniu braku aktywnego przydziału, sesji, oczekujących operacji i ważnych dopuszczonych certyfikatów. Pokaż poprzedni CN oraz ostrzeżenie o regułach firewalla. Wymagaj jawnej decyzji administratora o zwolnieniu, zapisanej w audycie. Nie skanuj automatycznie wszystkich reguł i nie modyfikuj ich.
- Nie wykonuj restartu całego demona przy zarządzaniu klientem. Testuj ciągłość innej sesji przed, w trakcie i po operacji.

## 8. Etap I3 — PKI, przekazanie profilu i odnowienie

W laboratorium rolę CA może pełnić odizolowany katalog na hoście poza repozytorium z testową PKI. Na serwerze wykonuj vpnctl. Adapter obsługuje eksport CSR i import podpisanej odpowiedzi bez wymagania stałego połączenia z CA. Na hoście podpisuj wyłącznie żądania zgodne z zamówionym typem i CN. Unikaj kopiowania prywatnego klucza CA na serwer. Nie uzależniaj bieżących logowań od dostępności CA.

| Operacja | Klucz urządzenia | Rezultat dla użytkownika |
|---|---|---|
| renew | Ten sam, tylko przy dostępnym CSR i zgodnym kluczu | Nowy certyfikat do bezpiecznego złożenia z dotychczasowym kluczem. Pełny .ovpn możliwy tylko z kluczem. |
| rekey | Nowa para, preferowana przy braku starego klucza | Nowy kompletny profil do importu |
| revoke | Wskazany certyfikat odwołany po numerze i wystawcy | Brak nowych połączeń i zakończenie odpowiedniej sesji |
| expiry | Bez zmian | Raport terminów certyfikatów klientów, CA, serwera i nextUpdate CRL |

- Zweryfikuj polecenia przez easyrsa help w zainstalowanej wersji. Nie zakładaj jednolitej semantyki renew, expire ani revoke-renewed. Ogranicz datę końcową ważnością wystawcy. Nie przechowuj prywatnych kluczy wszystkich użytkowników dla wygody ponownego eksportu.
- Przy planowej wymianie przygotuj nowy odcisk jako pending. Preferuj kontrolowane przełączenie z rozłączeniem starej sesji i aktywacją nowego odcisku przy zachowaniu tego samego CN i IP. Jeśli przewidujesz okres przejściowy do 7 dni, potwierdź zgodność CA, brak dwóch sesji z jednym IP i automatyczne wycofanie starej wersji. Przy utracie urządzenia natychmiast blokuj stary dostęp i nigdy nie przywracaj go przez rollback.
- CRL sprawdzaj przed publikacją pod kątem podpisu, wystawcy, terminów, numeru i braku utraty odwołań. Aktualizuj atomowo. Sprawdź odczyt przez vpn-svc po obniżeniu praw. Dodatkowo wymuś odmowę nowych prób przy braku lub niepoprawności CRL w czasie działania. Sam test startowy usługi nie wystarcza. Przetestuj brak CRL po uruchomieniu, uszkodzenie, zły podpis i wygaśnięcie.
- Eksport tylko w prywatnym katalogu runtime, automatyczne usuwanie przez timer i przy błędzie. Sprawdź pliki robocze i kopie Easy-RSA inline. Po usunięciu klucza export nie może obiecywać identycznego profilu. Dla cert bez hasła plik stanowi kompletne poświadczenie. Przekazuj przez uwierzytelniony kanał do konkretnego odbiorcy. TOTP rejestruj oddzielnie. Brak automatycznej wysyłki e-mail i publicznego serwera pobrań.

**Decyzje z 24.12.2026** (szczegóły w [ADR-002](docs/ADR-002-ca-i-wydania.md)), nadrzędne wobec tekstu powyżej:

- Dwa wspierane warianty, wybierane jawnie przy instalacji: CA na osobnej maszynie (zalecany) albo na serwerze VPN. Wspólny kod, różni się tylko miejsce podpisu. Klucz CA zawsze z hasłem.
- Zasada, że klucz CA nigdy nie trafia na serwer, dotyczy wariantu osobnego. Przejście z lokalnej na osobną oznacza nową CA i nowe profile.
- Po wymianie klucza stary profil przestaje działać od razu, bez okresu przejściowego.
- TOTP mają też osoby zdalne: QR do pliku, włączenie po potwierdzeniu kodem. Administrator dostarcza go sam, vpnctl niczego nie wysyła.
- Podpis bez Easy-RSA, wprost przez openssl.

## 9. Etap I4 — instalacja, aktualizacja i szybka iteracja

Przygotuj docelowe cele Makefile lub równoważne polecenia lab. Poniższe nazwy określają oczekiwany interfejs, nie istnieją jeszcze w repozytorium.

| Cel uruchamiany na hoście | Zadanie |
|---|---|
| make doctor | Odczyt zależności, menedżera, sieci, konfliktów i praw bez zmian |
| make test-unit | Testy offline bez uprawnień administratora |
| make lab-up | Utwórz albo zweryfikuj własne kontenery serwera i klientów, przygotuj pakiety, zapisz identyfikator. Obraz wybiera parametr IMAGE |
| make build | Zbuduj wersjonowane archiwum z jawnej listy plików i manifest SHA-256 |
| make lab-deploy | Prześlij wydanie, porównaj z sumą na hoście i uruchom instalator w kontenerze serwera |
| make lab-smoke | Połącz klienta z kontenera klienckiego z serwerem, sprawdź IP, ruch i czyste rozłączenie |
| make lab-auth | Wykonaj pełną macierz czterech polityk i przypadki odmowy |
| make lab-test | Testy cyklu życia, operacji równoległych, awarii i rollbacku |
| make lab-status | Podaj wersję, status usługi, testowe IP i wyniki bez sekretów |
| make lab-stop | Zatrzymaj własne procesy klienta i kontenery labu, zachowaj stan |
| make lab-destroy | Osobne jawne usunięcie tylko oznaczonego labu po weryfikacji ID i nazwy |

Codzienna iteracja powinna ograniczać się do test-unit, build, lab-deploy i wybranego testu. Nie przebudowuj kontenerów dla pojedynczej zmiany kodu. Przy dłuższych operacjach ustaw limity czasu, raportuj dokładny etap błędu i zawsze sprzątaj zasoby klienta w finally. Nie modyfikuj domyślnego profilu LXD.

### Instalator serwerowy

- Dostarcz tryby check, install, upgrade, rollback. Instalator jest niezależny od LXC i działa na wspieranych wydaniach Ubuntu i Debiana. Ustal docelowy katalog, np. /opt/vpnctl/releases/<wersja>, i przełącznik current zarządzany przez root. Zweryfikuj archiwum, odrzuć ścieżki bezwzględne, przejścia poza katalog, nieoczekiwane dowiązania i pliki. Przy wdrożeniu poza labem potwierdź autentyczność wydania z zaufanego kanału.
- Sprawdź stan przed zmianą, wykonaj spójny backup i zapisz manifest własnych plików. Powtórzenie nie nadpisuje lokalnych sekretów, CA, szablonów administratora ani adresów. Nie zastępuj konfiguracji innych instancji, cudzych reguł NAT, sysctl, DNS i WireGuard. Wyjątek dla własnej bramy opisuje ADR-003.
- Migracje przeprowadź na kopii próbnej. Zweryfikuj uprawnienia i działanie usług. Przeładuj tylko potrzebne elementy zainstalowanej instancji. Jeśli zmiana wymaga przerwania VPN, zaznacz to przed wdrożeniem.
- Wycofuj wersję oprogramowania wraz ze zgodnym schematem. Zachowuj blokady i najnowsze unieważnienia. Przy niepewności co do odwołań odmawiaj dostępu do czasu uzgodnienia stanu z CA. Nigdy nie przywracaj bezwarunkowo starszej CRL lub starego rejestru.

## 10. Etap I5 — monitoring, audyt i odtworzenie

- Dziennik administracyjny zawiera czas UTC, operatora, operację, wynik, CN, IP i numer seryjny, gdy są potrzebne. Używaj stabilnych kodów przyczyn. Nigdy nie zapisuj treści profilu, hasła, kodu OTP, QR, URI otpauth, zawartości środowiska lub tokenu. Nie włączaj debug PAM na rzeczywistych danych. Ogranicz retencję i dostęp do informacji o pracownikach.
- Utwórz timer systemd generujący atomowo /run/vpnctl/monitor/status.json. Zwracaj generated_at, counts, pending_operations, auth_errors, crl_readable, crl_days_remaining, ca_days_remaining, server_days_remaining, certyfikaty wygasające za 7 i 30 dni. Zabbix odczytuje tylko ten plik przez vfs.file.contents i kontroluje jego wiek. Nie udostępniaj socketu zarządzania ani sudo.
- Backup obejmuje spójną kopię SQLite przez API backup, konfigurację serwera, stan polityk i blokad, CCD, hashe, TOTP, klucze serwera, tls-crypt-v2, dziennik i metadane wydania. Pełny stan CA i jej klucz zabezpieczaj osobno. Szyfruj backup z oddzielnym przechowywaniem materiału do odtworzenia. Wyklucz eksporty, /run, tymczasowe dane uwierzytelniania i testowe profile.
- Wykonaj próbne odtworzenie wyłącznie w laboratorium. Sprawdź spójność PKI, status odwołań aktualniejszy od backupu, brak cofnięcia resetu hasła lub TOTP, brak zduplikowanych IP, prawa dostępu i zachowanie ważnych klientów. Jeśli nie można rozstrzygnąć stanu sekretów po przywróceniu, zablokuj dotknięte konta do ponownej rejestracji.

## 11. Macierz testów i kryteria odbioru

W każdym teście zapisuj ID, wersję wydania, środowisko, warunek początkowy, oczekiwany wynik, wynik zaobserwowany, czas trwania, bezpieczny dowód i status PASS, FAIL, BLOCKED lub NOT RUN. Przy odmowie potwierdź przyczynę po stronie serwera, brak sesji i brak dostępu przez tunel. Timeout sieciowy sam nie potwierdza prawidłowej odmowy. Przed serią odmów i po niej uruchom pozytywny test kontrolny z tego samego kontenera.

### 11.1. Macierz obowiązkowa klient LXC → serwer LXC

W każdym wierszu użyj właściwego certyfikatu dla danego urządzenia. Zmieniaj wyłącznie sposób podania danych i ich zawartość. Dla tej macierzy projekt zakłada ścisłe odrzucanie nadmiarowych pól, także w trybie cert. Zweryfikuj, co rzeczywiście przekazuje używany klient. Nie traktuj hasła złożonego wyłącznie z cyfr jako TOTP na podstawie wyglądu.

| Polityka serwera | Brak danych | Login i hasło | Login i TOTP | Login, hasło i TOTP w SCRV1 |
|---|---|---|---|---|
| cert | OK | odmowa | odmowa | odmowa |
| cert-pass | odmowa | OK | odmowa | odmowa |
| cert-totp | odmowa | odmowa | OK | odmowa |
| cert-pass-totp | odmowa | odmowa | odmowa | OK |

Użyj różnych wartości testowego hasła i TOTP. Generuj świeży kod z odrębnego narzędzia zgodnego z TOTP, korzystając z syntetycznego sekretu. Dla powtórzeń użyj celowo tej samej wartości. Nie zmieniaj zegara hosta. Po błędzie uwzględnij okno limitu prób. Do testu SCRV1 wykorzystaj rzeczywistą obsługę challenge klienta, np. jego lokalny management w izolowanym katalogu. Sam test funkcji parsującej nie zastępuje testu protokołu.

### 11.2. Scenariusze dodatkowe

Etap zaliczenia zależy od dostępności testowanej funkcji:

| Etap | Testy |
|---|---|
| L2 | A01–A07 oraz pomiar renegocjacji z TOTP |
| I1 | S02 |
| I2 | A08, A09, A10, N01–N07, P04, S03–S04 |
| I3 | P01–P03 |
| I4 | S01, S06, S07, końcowy test klienta na hoście i S08 |
| I5 | Kontrola monitoringu, kopii i odtworzenia |
| Każdy | S05 |

| ID | Próba | Oczekiwany dowód |
|---|---|---|
| A01 | Brak certyfikatu, obca CA, wygasły certyfikat, zły typ EKU, odwołany serial | Każdy wariant odrzucony osobno |
| A02 | Ten sam CN i poprawna CA, ale inny niezatwierdzony odcisk | Odmowa mimo pasującego CCD |
| A03 | Certyfikat A z poprawnymi danymi B, urządzenie tego samego właściciela z inną polityką | Wyłącznie polityka wskazanego certyfikatu i jego właściciela |
| A04 | Brak pola, niepoprawne hasło, błędny TOTP, wadliwy SCRV1, usunięcie obu dyrektyw klienta | Brak słabszego wariantu logowania |
| A05 | Powtórzenie TOTP sekwencyjne i równoległe | Tylko jedna udana autoryzacja w ramach zdefiniowanego okna |
| A06 | Przekroczenie limitu prób, potem odczekanie i poprawna próba | Limit działa, drugi użytkownik nadal się łączy, odzyskanie dostępu po limicie |
| A07 | Brak polityki, nieznany tryb, awaria PAM, brak sekretu lub błędne prawa | Odmowa dla dotkniętych klientów, komunikat diagnostyczny bez sekretów |
| A08 | Usunięta, nieczytelna, uszkodzona lub nieważna CRL po starcie | Nowe sesje odrzucone, alarm i powrót po poprawnej publikacji |
| A09 | Zaostrzenie polityki, reset hasła i TOTP podczas sesji | Stara sesja wygasa zgodnie z polityką, stare dane nie działają |
| A10 | Renegocjacja, utrata transportu, wznowienie, restart serwera | Udokumentowana obsługa ponownej autoryzacji bez pominięcia wymagań |
| N01 | Przydział ręczny i automatyczny, ponowne połączenie, restart LXC | Ten sam adres w bazie, CCD, statusie i w kontenerze klienta |
| N02 | Dwa równoległe add z tym samym IP, pełna pula i adresy wyłączone | Najwyżej jeden sukces na IP, brak osieroconych aktywnych certyfikatów |
| N03 | Brak CCD, błędny adres w CCD, konflikt IP lub plik DEFAULT | Bez przydziału zastępczego, raport audytu |
| N04 | Usunięcie, kolejne add, jawne ip release | Brak automatycznego dziedziczenia IP i zapis operatora zwalniającego |
| N05 | Dwa różne urządzenia i ponowne połączenie tym samym CN | Brak równoczesnych sesji z jednym IP, brak przerwania obcego klienta |
| N06 | Kontrolowany test zgodności źródłowego IP klienta z przydziałem, także dla wolnego IP | Obcy adres nie dociera do chronionej usługi. Jeśli dociera, zablokuj odbiór filtrowania po IP i zaprojektuj dodatkową kontrolę |
| N07 | Próbna reguła dla ograniczonego klienta w odizolowanej sieci testowej LXC | Dozwolony cel działa, drugi cel i usługi serwera są niedostępne, liczniki widzą IP przed SNAT |
| P01 | Odnowienie, rekey, wymiana przy utracie urządzenia | Stały IP, właściwy odcisk, poprzedni certyfikat odrzucony po wycofaniu |
| P02 | Niedostępna CA i blokada online, później synchronizacja CRL | Dostęp odebrany od razu, kolejka operacji zamknięta po synchronizacji |
| P03 | Usunięcie eksportu po TTL, przerwanie generowania, sprawdzenie katalogów roboczych | Brak dodatkowych kopii kluczy klienta i sekretów w archiwach |
| P04 | Zablokowanie konta z dwoma aktywnymi urządzeniami, potem odblokowanie | Obie sesje zakończone, wcześniejsza indywidualna blokada pozostaje |
| S01 | Test uprawnień vpn-svc, vpn-auth, zabbix i zwykłego użytkownika | Każdy odczytuje i zmienia tylko uprawnione zasoby |
| S02 | Nieprawidłowe identyfikatory, kolizje nazw i dowiązania w katalogu testowym | Odrzucenie bez zapisu poza dozwolonym katalogiem |
| S03 | Przerwanie po rezerwacji IP, podpisie, zapisie CCD i publikacji | audit wskazuje operację, recover działa idempotentnie, brak dostępu w stanie częściowym |
| S04 | Brak miejsca w testowym katalogu z limitem, zablokowane SQLite, niedostępny socket | Czytelny błąd, brak naruszenia innych sesji. Nie zapełniaj dysku hosta |
| S05 | Syntetyczne znaczniki haseł i sekretów w testach, kontrola logów i raportów | Brak sekretów w Git, argv, środowisku, journalu, debug, JSON i kopiach roboczych |
| S06 | Czysta instalacja, ponowna instalacja, upgrade i rollback | Zachowane dane, brak wskrzeszenia cofniętych uprawnień, poprawny test po każdej fazie |
| S07 | Wyłączenie komputera administracyjnego lub brak dostępu do katalogu projektu | LXC uwierzytelnia klientów z zainstalowanego wydania bez udziału repozytorium |
| S08 | Porównanie stanu hosta i sesji równoległych przed i po testach | Zachowane trasy, DNS, WireGuard, działające połączenie administracyjne, brak pozostawionych procesów |

Dla N07 można dodać w samym laboratorium izolowaną przestrzeń sieciową symulującą LAN z dwoma adresami usług. Sprawdź, że ruch rzeczywiście przechodzi przez FORWARD, a ruch do samego serwera przez INPUT. Nie uznawaj testu dwóch lokalnych adresów serwera za test przekazywania ruchu. Jeśli ograniczenia kontenera uniemożliwiają ten wariant, zgłoś BLOCKED bez rozszerzania uprawnień całego LXC. Dla N05 użyj osobnych kontenerów klientów. Sprawdź wariant DCO używany docelowo.

### 11.3. Testy końcowe urządzeń

Dla Windows, Androida i iOS zapisz wersję systemu oraz OpenVPN Connect. Na każdej platformie wykonaj cztery poprawne logowania, odmowę dla brakującego składnika, ponowny import po rekey, próbę starego profilu, uśpienie i wznowienie. Na telefonach sprawdź Wi-Fi ↔ sieć mobilna wyłącznie w dostępnym środowisku pilotażowym. Nie otwieraj laboratorium do Internetu. Zapisz zachowanie zapamiętywania loginu, hasła i kodu oraz sposób wyświetlania żądania OTP. Usuń profile testowe po zakończeniu. Niedostępne platformy oznacz NOT RUN.

## 12. Kolejność dostarczania i definicja zakończenia

- [x] L0 — raport hosta, wybrany backend, identyfikator labu, obrazy i test TUN w kontenerach serwera i klientów.
- [x] L1 — działający tunel między kontenerami, powtarzalne połączenie i sprzątanie, na Ubuntu 24.04, Ubuntu 26.04 i Debianie 13.
- [x] L2 — decyzja o autoryzacji poparta macierzą 4 × 4 i A01–A07, zmierzona renegocjacja z TOTP, jawnie opisane ograniczenia.
- [x] I1 — testy jednostkowe rejestru, walidacji, adresacji i kontroli praw.
- [x] I2 — CLI i menu, trwałe operacje, zarządzanie klientami, sesjami oraz automatyczne testy.
- [x] I3 — cały cykl życia certyfikatu i profilu, separacja CA i odtworzenie po awarii.
- [ ] I4 — zrobione: podpisane wydanie, instalacja na czystych kontenerach, aktualizacja i rollback. Zostaje: S08 i końcowy test klienta na hoście uruchomiony przez użytkownika.
- [ ] I5 — zrobione: status.json, alarmy, kopia i odtworzenie według instrukcji. Zostaje: szablon Zabbix, próba odtworzenia ze starszej kopii, kopie, test odtworzenia i raport wpływu na hosta.
- [ ] Pilotaż — osobna tabela dla Windows, Androida i iOS. Brak testów mobilnych nie blokuje zakończenia pracy laboratoryjnej, ale ogranicza deklarowany zakres zgodności.
- [ ] Przekazanie — README, instrukcja administratora, instalacji, użytkownika i wycofania, przykładowa konfiguracja bez sekretów, raport testów i lista otwartych ryzyk.

W raporcie końcowym podaj osobno stan implementacji, wynik testów Linux między kontenerami i końcowego testu z hosta, wynik zgodności platform i gotowość do wdrożenia. Nie publikuj wydania jako gotowego do produkcji przy niezaliczonej kontroli obowiązkowego certyfikatu, pominięciu składnika, konflikcie przydziału IP, nieskutecznej blokadzie, wycieku sekretów lub nierozstrzygniętej izolacji ruchu. Produkcję wdrażaj w osobnym zadaniu po sprawdzeniu rzeczywistych tras, interfejsów, polityki FORWARD, NAT, reguł WireGuard PostUp/PostDown i zapewnieniu awaryjnego dostępu administracyjnego. Nie przenoś laboratoryjnej PKI.

## 13. Dokumentacja do sprawdzenia dla zainstalowanych wersji

- [OpenVPN 2.6 Manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) — auth-user-pass-optional, via-file, CCD, CRL, management, zmienne certyfikatu, tokeny.
- [Kod auth-pam](https://github.com/OpenVPN/openvpn/blob/master/src/plugins/auth-pam/auth-pam.c) i [instrukcja modułu](https://github.com/OpenVPN/openvpn/blob/master/src/plugins/auth-pam/README.auth-pam) — porównaj z tagiem i poprawkami pakietu Ubuntu i Debiana.
- [Google Authenticator PAM](https://github.com/google/google-authenticator-libpam) — narzędzie rejestracji, format pliku, prawa i mechanizmy ograniczenia prób.
- [Easy-RSA](https://github.com/OpenVPN/easy-rsa/blob/master/README.quickstart.md) i [odnowienie i odwołanie](https://github.com/OpenVPN/easy-rsa/blob/master/doc/EasyRSA-Renew-and-Revoke.md).
- [OpenVPN Connect](https://openvpn.net/connect-docs/import-profile/) — import zunifikowanych plików.
- [Incus](https://linuxcontainers.org/incus/docs/main/), [LXD](https://documentation.ubuntu.com/lxd/latest/), [LXC](https://linuxcontainers.org/lxc/) — wybierz dokumentację wykrytego menedżera.

**Pierwsze zadanie po uzyskaniu dostępu do hosta.** Wykonaj L0 i L1, zapisz wynik, następnie przejdź do L2. Po każdym etapie aktualizuj docs/STATUS.md. Nie kończ na samym wygenerowaniu plików .ovpn.

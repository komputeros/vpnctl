# Polecenia, menu i ustawienia

Pełny spis dla vpnctl 0.6.1. Gotowe przepisy od potrzeby do wyniku są w [przykładach](PRZYKLADY.md).

## Zasady wspólne

- **Maszyna i konto:** `vpnctl` i `install.py` uruchamiasz na serwerze, na swoim koncie, przez `sudo`. `vpnctl-ca` uruchamiasz na maszynie CA, na swoim koncie, bez `sudo`.
- `LOGIN` to użytkownik, np. `anna`. `URZĄDZENIE` to login i nazwa urządzenia, np. `anna-laptop`. Pokazuje je `vpnctl list`.
- Login: małe litery bez polskich znaków, cyfry, kropka i podkreślenie, od litery, do 32 znaków. Nazwa urządzenia: małe litery, cyfry, myślnik i podkreślenie, do 24 znaków.
- Każde polecenie przyjmuje `--json` i `--help`. W tabelach ich nie powtarzam. Wyjątki: `menu`, `ca export` i `server-config` nie zmieniają swojego wyniku przez `--json`.

| Opcja | Działanie |
|---|---|
| `--json` | Wynik jako JSON, zobacz [JSON i kody wyjścia](#json-i-kody-wyjścia) |
| `--dry-run` | Sprawdza i pokazuje skutki, niczego nie zmienia |
| `--yes` | Nie pyta o potwierdzenie. Potrzebne w skryptach, bez terminala |
| `--ca-pass-file` | Hasło lokalnej CA z pliku zamiast z terminala. Plik musi należeć do roota i mieć prawa 600. W wariancie osobnym nic nie robi |

## vpnctl

`vpnctl` bez polecenia otwiera menu. `vpnctl --version` podaje wersję.

### Urządzenia i użytkownicy

| Polecenie | Co robi |
|---|---|
| `vpnctl add LOGIN` | Dodaje urządzenie, a przy pierwszym także użytkownika. [Opcje niżej](#opcje-add)<br>Opcje: `--device` `--auth` `--ip` `--days` `--description` `--password-stdin` `--totp-file` `--traffic` `--routes` `--dns` `--domain` `--dry-run` `--yes` `--ca-pass-file` |
| `vpnctl list` | Wszystkie urządzenia: metoda, adres, stan, ważność, dostęp przez VPN |
| `vpnctl show LOGIN` | Użytkownik, stan hasła i TOTP, urządzenia i ich ustawienia sieci |
| `vpnctl devices LOGIN` | Same urządzenia użytkownika |
| `vpnctl device disable URZĄDZENIE` | Blokuje urządzenie i kończy jego sesję. Adres zostaje<br>Opcje: `--dry-run` `--yes` |
| `vpnctl device enable URZĄDZENIE` | Odblokowuje<br>Opcje: `--dry-run` |
| `vpnctl device remove URZĄDZENIE` | Usuwa na stałe, odwołuje certyfikat, wycofuje adres<br>Opcje: `--dry-run` `--yes` `--ca-pass-file` |
| `vpnctl user disable LOGIN` | Blokuje konto i wszystkie jego urządzenia<br>Opcje: `--dry-run` `--yes` |
| `vpnctl user enable LOGIN` | Odblokowuje konto. Urządzenia zablokowane osobno zostają zablokowane<br>Opcje: `--dry-run` |
| `vpnctl user remove LOGIN` | Usuwa użytkownika, wszystkie urządzenia, hasło i TOTP<br>Opcje: `--dry-run` `--yes` `--ca-pass-file` |
| `vpnctl sessions` | Kto jest teraz połączony |
| `vpnctl disconnect URZĄDZENIE` | Kończy sesję bez blokady. Klient może połączyć się ponownie |

#### Opcje add

`--device` i `--auth` są obowiązkowe. Metoda logowania nie ma wartości domyślnej.

| Opcja | Wartość | Bez opcji |
|---|---|---|
| `--device` | Nazwa urządzenia, np. `laptop` | – |
| `--auth` | `cert`, `cert-pass`, `cert-totp` albo `cert-pass-totp` | – |
| `--ip` | Stały adres z puli | Pierwszy wolny |
| `--days` | Ważność certyfikatu, 1–3650 dni | 365 |
| `--description` | Opis nowego użytkownika | Pusty |
| `--password-stdin` | Hasło VPN z pierwszego wiersza wejścia | Pytanie na terminalu |
| `--totp-file` | `png`, `svg` albo `txt`: TOTP do pliku dla osoby zdalnej | Kod QR na terminalu |
| `--traffic` | `full`: cały ruch przez VPN, `split`: tylko sieci urządzenia | Jak dla wszystkich |
| `--routes` | Sieci tylko tego urządzenia, po spacji, albo `none` | Jak dla wszystkich |
| `--dns` | Do czterech serwerów DNS albo `none` | Jak dla wszystkich |
| `--domain` | Domena wyszukiwania albo `none` | Jak dla wszystkich |

O hasło i TOTP program pyta tylko wtedy, gdy metoda ich wymaga, a użytkownik ich jeszcze nie ma. Są wspólne dla wszystkich jego urządzeń.

Metody logowania:

| Metoda | Użytkownik podaje | Dla kogo |
|---|---|---|
| `cert` | Nic, wystarczy plik profilu | Sondy i urządzenia bez obsługi |
| `cert-pass` | Login i hasło | Gdy TOTP nie wchodzi w grę |
| `cert-totp` | Login i kod w polu hasła | Gdy hasło jest niewygodne |
| `cert-pass-totp` | Login, hasło i kod | Pracownicy, zalecane |

### Logowanie, hasła i TOTP

| Polecenie | Co robi |
|---|---|
| `vpnctl auth set URZĄDZENIE {cert,cert-pass,cert-totp,cert-pass-totp}` | Zmienia metodę i wydaje nowy profil<br>Opcje: `--days` `--password-stdin` `--totp-file` `--dry-run` `--yes` `--ca-pass-file` |
| `vpnctl passwd LOGIN` | Nowe hasło VPN. Kończy sesje, które go używają<br>Opcje: `--password-stdin` `--dry-run` |
| `vpnctl mfa status LOGIN` | Czy TOTP działa albo czeka na potwierdzenie |
| `vpnctl mfa reset LOGIN` | Stary TOTP przestaje działać od razu, potem rejestracja nowego<br>Opcje: `--later` `--file` `--dry-run` `--yes` |
| `vpnctl mfa enroll LOGIN` | Rejestruje TOTP, gdy użytkownik go nie ma<br>Opcje: `--file` |
| `vpnctl mfa confirm LOGIN` | Włącza TOTP przekazany w pliku, po podaniu kodu z telefonu<br>Opcje: `--code` |

- `--later`: tylko unieważnia, bez rejestracji nowego.
- `--file` z wartością `png`, `svg` albo `txt`: zapisuje TOTP do pliku dla osoby zdalnej.
- `--code`: 6 cyfr. Bez opcji program zapyta.

Hasło VPN ma co najmniej 12 znaków i najwyżej 256 bajtów.

### Profile i certyfikaty

| Polecenie | Co robi |
|---|---|
| `vpnctl rekey URZĄDZENIE` | Nowy klucz i profil, ten sam adres. `--lost` od razu odbiera dostęp staremu<br>Opcje: `--days` `--lost` `--dry-run` `--yes` `--ca-pass-file` |
| `vpnctl renew URZĄDZENIE` | Nowy certyfikat dla tego samego klucza, plik `.crt`<br>Opcje: `--days` `--dry-run` `--yes` `--ca-pass-file` |
| `vpnctl expiry` | Co wygasa w ciągu podanej liczby dni, domyślnie 30<br>Opcje: `--days` |
| `vpnctl export clean` | Usuwa wydane profile starsze niż 30 minut, z `--all` wszystkie<br>Opcje: `--all` |

Profile i pliki TOTP leżą w `/run/vpnctl/export` i same znikają po 30 minutach.

### CA

| Polecenie | Co robi |
|---|---|
| `vpnctl ca status` | Gdzie jest CA, jej odcisk, co czeka na podpis, ważność CRL |
| `vpnctl ca export` | Osobna CA: żądanie na standardowe wyjście, przekieruj je do pliku |
| `vpnctl ca import PLIK` | Osobna CA: wczytuje odpowiedź. Opcja podaje oczekiwany odcisk przy pierwszym imporcie zamiast pytania<br>Opcje: `--fingerprint` |
| `vpnctl ca sign` | CA na serwerze: podpisuje oczekujące i wydaje nową CRL<br>Opcje: `--ca-pass-file` |
| `vpnctl ca renew-server` | Nowy klucz i certyfikat serwera. Działa po restarcie OpenVPN<br>Opcje: `--ca-pass-file` |

### Sieć

| Polecenie | Co robi |
|---|---|
| `vpnctl network show` | Ustawienia wspólne, wyjątki urządzeń i problemy |
| `vpnctl network set` | Zmienia ustawienia wspólne<br>Opcje: `--traffic` `--dns` `--domain` `--routes` `--nat` `--dry-run` `--yes` |
| `vpnctl network device URZĄDZENIE [split,full,default]` | Ustawienia jednego urządzenia. Bez trybu i opcji tylko je pokazuje<br>Opcje: `--routes` `--dns` `--domain` `--dry-run` `--yes` |
| `vpnctl network apply` | Stosuje ustawienia z pliku jeszcze raz, np. po ręcznej zmianie |
| `vpnctl network reset` | Tryb split, bez DNS i NAT, bez ustawień własnych urządzeń. Wspólne sieci zostają<br>Opcje: `--dry-run` `--yes` |

| Opcja | W `network set` | W `network device` |
|---|---|---|
| `--traffic` | `split` albo `full` | Zamiast opcji podajesz `split`, `full` albo `default` po nazwie urządzenia |
| `--routes` | Sieci firmowe albo `none` | Sieci urządzenia, `none` albo `default` |
| `--dns` | Do czterech adresów IPv4 albo `none` | Tak samo albo `default` |
| `--domain` | Np. `firma.lan` albo `none` | Tak samo albo `default` |
| `--nat` | `on`: przekazywanie, NAT i blokady robi vpnctl, `off`: robisz to sam | – |

`none` znaczy „brak”, a `default` „jak dla wszystkich”. Kilka wartości podaj po spacji.

### Adresy

| Polecenie | Co robi |
|---|---|
| `vpnctl ip list` | Przydzielone i wycofane adresy |
| `vpnctl ip free` | Ile adresów jest wolnych i najbliższe z nich |
| `vpnctl ip release ADRES` | Zwalnia adres usuniętego urządzenia do ponownego użycia<br>Opcje: `--dry-run` `--yes` |

### Ustawienia i kontrola

| Polecenie | Co robi |
|---|---|
| `vpnctl settings show` | Najważniejsze ustawienia |
| `vpnctl settings token-lifetime CZAS` | Jak długo po zalogowaniu nie pytać o hasło i kod, np. `12h`. Zakres od `5m` do `168h`<br>Opcje: `--dry-run` `--yes` |
| `vpnctl doctor` | Programy, usługi, certyfikaty, przekazywanie pakietów, NAT i trasy serwera |
| `vpnctl audit` | Porównuje bazę z plikami, CA, CRL i zaporą |
| `vpnctl monitor` | Terminy i usługi, zapisuje `status.json` |
| `vpnctl recover` | Doprowadza przerwaną operację do bezpiecznego stanu. Numer podaje `audit`<br>Opcje: `--operation` |
| `vpnctl server-config` | Wypisuje konfigurację OpenVPN, jaka wynika z ustawień |
| `vpnctl menu` | Menu |

## Menu

`sudo vpnctl` albo `sudo vpnctl menu`. Menu uruchamia te same polecenia i zadaje te same pytania. `0` lub Enter wraca.

| Pozycja | Polecenie |
|---|---|
| 1. Dodaj urządzenie | `add` |
| 2. Lista urządzeń | `list` |
| 3. Szczegóły użytkownika | `show` |
| 4. Aktywne sesje | `sessions` |
| 5. Rozłącz sesję | `disconnect` |
| 6. Zablokuj urządzenie | `device disable` |
| 7. Odblokuj urządzenie | `device enable` |
| 8. Usuń urządzenie | `device remove` |
| 9. Zmień hasło użytkownika | `passwd` |
| 10. Zresetuj TOTP użytkownika | `mfa reset` |
| 11. Zapisz nowy TOTP do pliku (osoba zdalna) | `mfa reset --file png` albo `mfa enroll --file png` |
| 12. Potwierdź TOTP kodem od użytkownika | `mfa confirm` |
| 13. Zmień metodę logowania | `auth set` |
| 14. Wydaj nowy klucz i profil | `rekey` |
| 15. Urządzenie zgubione: odbierz dostęp i wydaj nowy profil | `rekey --lost` |
| 16. Zablokuj konto | `user disable` |
| 17. Odblokuj konto | `user enable` |
| 18. Usuń konto | `user remove` |
| 19. Adresy | `ip list` |
| 20. Zwolnij wycofany adres | `ip release` |
| 21. Wygasające certyfikaty | `expiry` |
| 22. CA: stan, podpisy i CRL | `ca status` |
| 23. CA na tym serwerze: podpisz oczekujące i odśwież CRL | `ca sign` |
| 24. Ważność tokenu sesji | `settings token-lifetime` |
| 25. Kontrola spójności | `audit` |
| 26. Sieć dla wszystkich: DNS, cały ruch przez VPN, NAT | `network set`, `network reset` |
| 27. Sieć jednego urządzenia: cały ruch albo wskazane sieci | `network device` |

Tylko z wiersza poleceń: `renew`, `ca export`, `ca import`, `ca renew-server`, `doctor`, `monitor`, `recover`, `ip free`, `export clean`, `network apply`, `server-config`.

## vpnctl-ca

Program z rozpakowanej paczki, na maszynie CA, na Twoim zwykłym koncie, zawsze tym samym. Odmawia pracy jako root.

| Polecenie | Co robi |
|---|---|
| `vpnctl-ca init` | Tworzy nową CA i pokazuje jej odcisk |
| `vpnctl-ca sign ŻĄDANIE` | Pokazuje żądanie, pyta o zgodę i hasło, zapisuje odpowiedź<br>Opcje: `--out` `--allow-server` `--crl-days` |
| `vpnctl-ca status` | Ważność, odcisk, liczba wydanych i unieważnionych |
| `vpnctl-ca passwd` | Zmienia hasło klucza |

- `--dir` przed poleceniem: katalog CA, domyślnie `~/vpnctl-ca`.
- `--out`: plik odpowiedzi, obowiązkowy.
- `--allow-server`: pozwala podpisać certyfikat serwera. Podawaj tylko wtedy, gdy go zamawiasz.
- `--crl-days`: ważność CRL, od 7 do 397 dni, domyślnie 180.

## install.py

Na serwerze przez `sudo`. Pierwszy raz z rozpakowanej paczki, później z `/opt/vpnctl/current/install.py`.

| Polecenie | Co robi |
|---|---|
| `install.py check` | Sprawdza, czy można instalować. Niczego nie zmienia |
| `install.py install` | Instaluje albo naprawia instalację tej samej wersji. Danych nie nadpisuje |
| `install.py upgrade PACZKA` | Sprawdza podpis i przechodzi na nowszą wersję. Obok paczki musi leżeć plik `.sig` |
| `install.py rollback` | Wraca do poprzedniej wersji programu, bez zmiany danych |

Opcje pierwszej instalacji. Potem ustawienia zmienia się przez `vpnctl`:

| Opcja | Wartość | Bez opcji |
|---|---|---|
| `--remote` | Publiczny adres lub nazwa serwera | Obowiązkowa |
| `--ca` | `separate` albo `local` | Obowiązkowa |
| `--release-key` | Plik `release.pub`. Nim serwer sprawdza podpis paczek | Obowiązkowa |
| `--port` | Port UDP | 1194 |
| `--subnet` | Prywatna podsieć VPN od /16 do /27 | `10.203.47.0/24` |
| `--route` | Sieć firmowa, można powtórzyć | Brak |
| `--dns` | Serwer DNS dla klientów, można powtórzyć | Brak |
| `--domain` | Domena wyszukiwania | Brak |
| `--traffic` | `split` albo `full` | `split` |
| `--nat` | `on` albo `off` | `on`, gdy podasz `--route`, `--dns` lub `--traffic full` |
| `--ca-pass-file` | Hasło lokalnej CA z pliku roota | Pytanie na terminalu |

## Plik ustawień

`/etc/vpnctl/vpnctl.conf`, właściciel root, prawa 600. Większość wartości zmienia polecenie. Po ręcznej zmianie uruchom `sudo vpnctl network apply`, co może rozłączyć klientów.

| Ustawienie | Domyślnie | Znaczenie |
|---|---|---|
| `network.subnet` | `10.203.47.0/24` | Podsieć VPN. Nie zmieniaj jej, gdy są już urządzenia |
| `network.server_ip` | `10.203.47.1` | Adres serwera w VPN |
| `network.pool_start` | `10.203.47.10` | Początek puli dla urządzeń |
| `network.pool_end` | `10.203.47.250` | Koniec puli |
| `network.exclude` | puste | Adresy, których nie wolno przydzielać |
| `network.routes` | puste | Wspólne sieci firmowe. Zmienia je `network set` |
| `network.traffic` | `split` | Wspólny tryb ruchu. Zmienia go `network set` |
| `network.dns` | puste | Wspólny DNS. Zmienia go `network set` |
| `network.domain` | puste | Wspólna domena. Zmienia ją `network set` |
| `network.nat` | puste | `on` albo `off`. Puste: brama włączy się, gdy będzie potrzebna |
| `server.instance` | `vpnctl` | Nazwa instancji OpenVPN. Nie zmieniaj |
| `server.remote` | puste | Adres serwera w profilach. Zmiana dotyczy tylko nowych profili |
| `server.port` | `1194` | Port UDP, także w nowych profilach |
| `server.name` | `vpnctl-server` | Nazwa w certyfikacie serwera. Nie zmieniaj |
| `auth.token_lifetime` | `8h` | Zmienia je `settings token-lifetime` |
| `certificates.days` | `365` | Ważność nowych certyfikatów |
| `certificates.warn_days` | `30` | Domyślny zakres `expiry` |
| `export.ttl_minutes` | `30` | Po ilu minutach znikają profile |
| `ca.mode` | z instalacji | `local` albo `separate`. Nie zmieniaj ręcznie, zobacz [zmianę miejsca CA](WDROZENIE.md#zmiana-miejsca-ca) |

## JSON i kody wyjścia

Z `--json` wynik jest zawsze jednym wierszem na standardowym wyjściu, także przy błędzie:

```json
{"ok": true, "data": {"count": 239, "next": ["10.203.47.12"]}}
{"ok": false, "error": "Nie ma użytkownika nikt.", "code": 2}
```

Błąd może mieć dodatkowe pola: `operation` (numer do `recover`), `findings` (z `audit`), `checks` (z `doctor`), `status` (z `monitor`).

| Kod | Znaczenie | Co zrobić |
|---|---|---|
| 0 | Gotowe | – |
| 2 | Złe dane, brak potwierdzenia albo przerwanie | Popraw polecenie. W skrypcie dodaj `--yes` |
| 3 | Konflikt, np. zajęty adres, albo trwa inna operacja | Sprawdź stan, ewentualnie powtórz |
| 4 | Brak uprawnień, zależności lub gotowości | Użyj `sudo`, sprawdź `vpnctl doctor` |
| 5 | Błąd wykonania | Zobacz [rozwiązywanie problemów](PROBLEMY.md) |
| 6 | Stan wymaga dokończenia albo kontrola coś znalazła | `vpnctl audit`, potem podane polecenie |

Przykłady użycia w skryptach są w [przykładach](PRZYKLADY.md#json-w-skryptach).

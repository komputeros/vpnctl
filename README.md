# vpnctl

Zarządzanie klientami OpenVPN Community: urządzenia, stałe adresy, cztery metody logowania (certyfikat, z hasłem, z kodem TOTP, z hasłem i kodem), polecenia i menu po polsku.

CA działa na osobnej maszynie (zalecane) albo na serwerze VPN. Wariant wybierasz przy instalacji.

Przez VPN może iść ruch do sieci firmowych albo cały ruch. Serwer przekazuje klientom DNS, a przekazywanie pakietów i NAT vpnctl ustawia sam: `vpnctl network set --help`. Każde urządzenie może mieć własny tryb, sieci i DNS: `vpnctl network device --help`.

**Program sprawdzono w kontenerach.** Nadaje się do wypróbowania i pilotażu. Wyniki testów i otwarte decyzje: [docs/STATUS.md](docs/STATUS.md). Projekt: [logowanie](docs/ADR-001-auth.md), [CA, TOTP i wydania](docs/ADR-002-ca-i-wydania.md), [sieć](docs/ADR-003-siec.md). Plan: [PLAN.md](PLAN.md).

## Wypróbowanie w laboratorium

Potrzebne: LXD dostępny bez sudo i Python 3. Wszystko dzieje się w trzech kontenerach `vpnctl-lab-<id>-*`, sieć hosta się nie zmienia. Listę laboratoriów pokazuje `make lab-status`. Pierwsze tworzy `make lab-new`.

1. Uruchom kontenery i czystą instalację vpnctl (około pół minuty). **Kasuje dane testowe tego laboratorium.**

   ```bash
   make lab-try ID=e5d914
   ```

2. Otwórz menu i wybierz „Dodaj urządzenie”: login `test`, nazwa `laptop`, metoda „certyfikat + hasło”, adres i ważność puste (Enter), potem hasło testowej CA (wypisał je `make lab-try`) i hasło VPN co najmniej 12 znaków. `0` wychodzi z menu.

   ```bash
   make lab-menu ID=e5d914
   ```

3. Połącz się prawdziwym klientem z drugiego kontenera. Podaj login `test` i to samo hasło. Sukces to wiersz `Initialization Sequence Completed`. Ctrl+C rozłącza.

   ```bash
   make lab-connect ID=e5d914 CN=test-laptop
   ```

4. W trakcie połączenia możesz w drugim terminalu otworzyć menu i sprawdzić „Aktywne sesje”, „Zablokuj urządzenie” albo „Ważność tokenu sesji”.

5. Zatrzymaj kontenery. Dane zostają do następnego `make lab-try`.

   ```bash
   make lab-stop ID=e5d914
   ```

Pojedyncze polecenie zamiast menu: `lxc exec vpnctl-lab-e5d914-srv -- vpnctl list`. Pełna lista: `vpnctl --help`.

## Wdrożenie na serwerze

Instrukcja od czystego Debiana lub Ubuntu, z podziałem na maszyny i konta: [docs/WDROZENIE.md](docs/WDROZENIE.md). Przeczytaj najpierw „Zanim wdrożysz”.

## Czas ważności logowania

Domyślnie 8 godzin. Zmiana działa od razu, bez restartu OpenVPN: `vpnctl settings token-lifetime 12h` albo menu „Ważność tokenu sesji”. Zakres od `5m` do `168h`.

## Testy

`make test-unit` działa na hoście bez roota. Testy w kontenerach opisuje [docs/STATUS.md](docs/STATUS.md).

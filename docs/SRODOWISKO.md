# Środowisko

Czego potrzebujesz do prawdziwego VPN i jak wypróbować vpnctl bez serwera, [na jednym komputerze](#laboratorium-lxd).

## Serwer

- Debian 13 albo Ubuntu 24.04, czysta instalacja. Może to być zwykła maszyna wirtualna.
- Publiczny adres IPv4. Serwer za routerem? Przekieruj na niego port UDP 1194.
- Twoje konto z `sudo` i dostęp przez SSH.
- Druga droga na serwer, np. konsola u dostawcy. Przyda się, gdy zapora odetnie SSH.

Zdecyduj wcześniej o adresie serwera, np. `vpn.firma.pl`. Trafia do każdego profilu, więc zmiana oznacza nowe profile dla wszystkich. Nazwa jest lepsza niż sam numer IP.

VPN używa sieci `10.203.47.0/24`. Masz już taką w firmie? Przy instalacji podaj inną w `--subnet`.

🖥️ **Serwer**. Szybka kontrola:

```bash
test -c /dev/net/tun && echo "TUN jest"
timedatectl show -p NTPSynchronized
```

✅ Widać `TUN jest` i `NTPSynchronized=yes`. Bez dobrego zegara nie działają kody z telefonu.

## Maszyna CA

Tylko gdy wybierasz [CA na osobnym komputerze](START-OSOBNA-CA.md).

- Stary laptop z Debianem albo Ubuntu i zaszyfrowanym dyskiem.
- Włączasz go tylko do zatwierdzania, co najmniej raz na 3 miesiące.
- Dobrze ustawiony zegar.
- Nie na tym samym serwerze ani na tym samym koncie u dostawcy. Wtedy nie byłaby osobna.

## Twój komputer

- Linux z programami `git`, `make`, `openssl` 3 i klientem SSH.
- Pobrany projekt.
- Klucz do podpisywania paczek powstaje w `~/.config/vpnctl-release`. Zrób jego kopię. [Zgubiony klucz lub hasło](PROBLEMY.md#zgubione-hasło-do-podpisywania-paczek) da się wymienić.

## Urządzenia pracowników

- **Linux:** pakiet `openvpn` 2.6 lub nowszy. Sprawdzone.
- **Windows, Mac, Android, iPhone:** aplikacja OpenVPN Connect. Jeszcze nie sprawdziliśmy.
- **Kody z telefonu:** aplikacja typu Google Authenticator.

Zacznij od jednej osoby z każdego systemu. Kroki dla niej są w [instrukcji pracownika](UZYTKOWNIK.md).

## Laboratorium LXD

Serwer i dwa komputery w kontenerach, wszystko u Ciebie. Bez `sudo` i bez zmian w Twojej sieci.

Potrzebujesz działającego LXD i konta w grupie `lxd`. Ta grupa daje prawa jak root, więc dodawaj do niej tylko siebie.

💻 **Twój komputer**, w katalogu projektu:

**1. Utwórz laboratorium.** Zapamiętaj numer, który wypisze. Niżej wstawiaj go zamiast `NUMER`.

```bash
make lab-new
```

**2. Zainstaluj w nim vpnctl.** Na końcu zobaczysz testowe hasło CA. To polecenie kasuje wcześniejsze dane tego laboratorium.

```bash
make lab-try ID=NUMER
```

**3. Dodaj osobę w menu.** Wybierz „Dodaj urządzenie”, login `test`, urządzenie `laptop`, metoda „certyfikat + hasło”. `0` wychodzi z menu.

```bash
make lab-menu ID=NUMER
```

**4. Połącz się** z drugiego kontenera, loginem `test` i jego hasłem.

```bash
make lab-connect ID=NUMER CN=test-laptop
```

✅ `Initialization Sequence Completed` oznacza, że VPN działa. Ctrl+C rozłącza.

**5. Skończ.** `lab-stop` tylko zatrzymuje, `lab-destroy` usuwa na zawsze.

```bash
make lab-stop ID=NUMER
make lab-destroy ID=NUMER
```

Inny system: `make lab-new IMAGE=images:debian/13`.

### Laboratorium nie działa?

- **`permission denied`:** dodaj konto do grupy `lxd` i zaloguj się ponownie.
- **Kontener nie ma sieci:** sprawdź `lxc network list` i zaporę. Często przeszkadza Docker.
- **Laboratorium jest zajęte:** trwa w nim test. Poczekaj albo utwórz drugie.

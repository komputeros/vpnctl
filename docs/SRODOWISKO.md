# Przygotowanie środowiska

Co przygotować, zanim zaczniesz [wdrożenie](WDROZENIE.md), i jak zbudować laboratorium do prób. Same polecenia instalacji są we wdrożeniu, tu jest lista wymagań i kontrola, czy wszystko gotowe.

| Chcesz | Potrzebujesz |
|---|---|
| Wypróbować vpnctl bez serwera | [Laboratorium LXD](#laboratorium-lxd) na jednym komputerze |
| Wdrożyć, CA na serwerze | Serwer, komputer administratora, urządzenia klientów |
| Wdrożyć, osobna CA (zalecane) | To samo i maszyna CA |

Co wybrać, pomaga zdecydować tabela [„Wybierz miejsce CA”](WDROZENIE.md#wybierz-miejsce-ca).

## Decyzje przed instalacją

Zapisz odpowiedzi. Trzy pierwsze trafiają do profili albo adresów i trudno je później zmienić.

| Pytanie | Przykład | Wskazówka |
|---|---|---|
| Adres serwera dla klientów | `vpn.twojafirma.pl` | Lepsza nazwa niż adres IP: przy zmianie serwera zmienisz tylko DNS |
| Port UDP | `1194` | Musi być otwarty na routerze i u dostawcy |
| Podsieć VPN | `10.203.47.0/24` | Inna niż sieć firmy i typowe sieci domowe |
| Miejsce CA | osobna maszyna | Późniejsza zmiana to nowe profile dla wszystkich |
| Sieci firmowe | `10.20.0.0/16` | Można zmienić w każdej chwili |
| Serwer DNS i domena | `10.20.0.53`, `firma.lan` | DNS musi odpowiadać serwerowi VPN |
| Kto ma mieć cały ruch przez VPN | osoby w podróży | Ustawiasz osobno dla każdego urządzenia |

## Serwer

- Czysty Debian 13, Ubuntu 24.04 albo 26.04. Na innych systemach instalator ostrzega, że ich nie testowano.
- systemd i `/dev/net/tun`. Zwykła maszyna wirtualna to ma. W kontenerze TUN trzeba czasem włączyć u dostawcy.
- Publiczny adres IPv4 albo przekierowany port UDP. Klienci łączą się po IPv4.
- Dostęp do sieci firmowej, jeśli mają z niej korzystać klienci.
- Poprawny czas. Od niego zależą kody TOTP i certyfikaty.
- Dostęp przez SSH i druga droga awaryjna, np. konsola u dostawcy.

Wielkości serwera dla dużej liczby klientów nie mierzono. Jedno sprawdzenie hasła zajmuje około 32 MiB pamięci, naraz liczą się najwyżej dwa.

**SERWER, administrator.** Szybka kontrola:

```bash
. /etc/os-release; echo "$PRETTY_NAME"
test -c /dev/net/tun && echo "TUN: jest"
timedatectl show -p NTPSynchronized
ip -4 route
```

`NTPSynchronized=yes` jest potrzebne. Na liście tras nie może być wybranej podsieci VPN.

Dalej: [konta](WDROZENIE.md#1-konta), [pakiety](WDROZENIE.md#2-pakiety-i-czas), [zapora](WDROZENIE.md#6-zapora).

## Maszyna CA

Tylko przy osobnej CA. Wystarczy stary laptop albo mała maszyna wirtualna na komputerze, któremu ufasz.

- Debian lub Ubuntu z pakietami `openssl`, `python3` i `openssh-client`.
- Zaszyfrowany dysk, żadnych usług dostępnych z sieci. Włączana tylko do podpisów, co najmniej raz na 3 miesiące.
- Zwykłe konto `vpnca`, bez sudo.
- Zegar zgodny z serwerem co do minuty.
- Miejsce na kopię katalogu `~/vpnctl-ca` na osobnym nośniku.

Nie umieszczaj jej na tym samym serwerze ani u tego samego dostawcy na tym samym koncie. Taka CA nie jest osobna.

**MASZYNA CA, vpnca.** Szybka kontrola:

```bash
openssl version
python3 --version
date -u
```

## Komputer administratora

- Kopia repozytorium, `git`, `make`, `openssl` 3 i klient SSH.
- Klucz SSH z hasłem. Hasła do serwera i roota przez SSH wyłączysz w [kroku 1](WDROZENIE.md#ssh-tylko-z-kluczem).
- Klucz podpisu wydań w `~/.config/vpnctl-release`, poza repozytorium. Zrób jego kopię: bez niego nie zaktualizujesz serwera zwykłą drogą.
- Menedżer haseł na hasło CA, klucza wydań i kopii zapasowych.

**KOMPUTER ADMINA, zwykły użytkownik.** Szybka kontrola, w katalogu projektu:

```bash
git status --short
make test-unit
```

Testy nie potrzebują roota ani sieci i niczego nie zmieniają w systemie. Potrzebują programów `openvpn`, `openssl` i `qrencode`.

## Urządzenia klientów

| System | Aplikacja | Stan |
|---|---|---|
| Linux | `openvpn` 2.6 lub nowszy z pakietu | Sprawdzony |
| Windows, macOS, Android, iOS | [OpenVPN Connect](https://openvpn.net/client/) | Nie sprawdzano u nas |

Przy metodach z TOTP użytkownik potrzebuje też aplikacji uwierzytelniającej. Wszystko, co ma zrobić, jest w [jego instrukcji](UZYTKOWNIK.md). Pilotaż zacznij od jednej osoby z każdego systemu.

## Laboratorium LXD

Serwer i klienci w kontenerach na jednym komputerze. Nie wymaga sudo i nie zmienia sieci hosta. Każde laboratorium ma własny numer i własne kontenery `vpnctl-lab-NUMER-*`, a skrypty nie ruszają innych.

Potrzebne: Linux, LXD z działającą siecią i dostępem do internetu, Python 3, `make`. Twoje konto musi należeć do grupy `lxd`. Pamiętaj, że ta grupa daje uprawnienia równe rootowi hosta.

**KOMPUTER ADMINA, zwykły użytkownik.** Kontrola:

```bash
lxc version
lxc network list
make lab-status
```

### Pierwsze uruchomienie

1. Utwórz laboratorium. Polecenie wypisze jego numer, dalej zapisany jako `NUMER`.

   ```bash
   make lab-new
   ```

   Inny system: `make lab-new IMAGE=images:debian/13` albo `IMAGE=ubuntu:26.04`.

2. Zainstaluj vpnctl. **Kasuje dane testowe tego laboratorium.** Na końcu wypisze hasło testowej CA.

   ```bash
   make lab-try ID=NUMER
   ```

3. Otwórz menu i wybierz „Dodaj urządzenie”: login `test`, nazwa `laptop`, metoda „certyfikat + hasło”, dalej Enter, a w „Co ma iść przez VPN” pierwsza pozycja. Potem hasło CA i hasło VPN, co najmniej 12 znaków. `0` wychodzi z menu.

   ```bash
   make lab-menu ID=NUMER
   ```

4. Połącz się prawdziwym klientem z drugiego kontenera. Podaj login `test` i to samo hasło. Sukces to `Initialization Sequence Completed`. Ctrl+C rozłącza.

   ```bash
   make lab-connect ID=NUMER CN=test-laptop
   ```

5. W trakcie połączenia możesz w drugim terminalu otworzyć menu i sprawdzić „Aktywne sesje” albo „Zablokuj urządzenie”. Pojedyncze polecenie:

   ```bash
   lxc exec vpnctl-lab-NUMER-srv -- vpnctl list
   ```

6. Zatrzymaj kontenery. Dane zostają do następnego `make lab-try`.

   ```bash
   make lab-stop ID=NUMER
   ```

Całkowite usunięcie laboratorium: `make lab-destroy ID=NUMER`. Testy, które się w nim uruchamia, opisuje [rozwój i testy](ROZWOJ.md).

### Gdy laboratorium nie działa

| Objaw | Naprawa |
|---|---|
| `permission denied` przy `lxc` | Dodaj konto do grupy `lxd` i zaloguj się ponownie |
| Kontener nie dostaje adresu | Sprawdź `lxc network list` i zaporę hosta. Częsty konflikt to Docker |
| Komunikat, że laboratorium jest zajęte | Trwa w nim inny test. Poczekaj albo utwórz kolejne |

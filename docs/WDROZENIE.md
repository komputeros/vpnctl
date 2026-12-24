# Wdrożenie vpnctl na serwerze

Od czystej instalacji Debiana 13 albo Ubuntu 24.04 do pierwszego połączonego klienta. Polecenia wykonuj po kolei. Przed każdym blokiem podano maszynę i konto.

## Zanim wdrożysz

vpnctl 0.3.0 to prototyp po testach w kontenerach. Nadaje się do pilotażu z kilkoma osobami. Przed szerszym użyciem brakuje:

- **Osobnej CA.** Klucz CA leży bez hasła na serwerze VPN. Kto przejmie konto root, może wystawiać certyfikaty.
- **Monitoringu.** Nikt nie dostanie alarmu, gdy usługa padnie albo CRL przestanie się odświeżać. Po 30 dniach bez odświeżenia serwer odrzuci wszystkie połączenia.
- **Pełnej aktualizacji i wycofania zmian.** Jest wymiana programu i kopia zapasowa. Nie ma automatycznego powrotu do poprzedniego stanu.
- **Podpisu wydania.** Suma kontrolna wykrywa uszkodzenie pliku, ale nie dowodzi, kto go przygotował.
- **Sprawdzenia aplikacji OpenVPN Connect** na Windows, Androidzie i iOS. Testowano tylko klienta OpenVPN na Linuksie.
- **Zdalnej rejestracji TOTP.** Kod QR widać tylko na terminalu administratora, więc użytkownik musi być przy nim.
- **Sprawdzenia poza kontenerem:** prawdziwego routera i zapory dostawcy, startu fizycznej maszyny, dużej liczby klientów, IPv6.

## Maszyny i konta

| Maszyna | Do czego służy |
|---|---|
| SERWER | OpenVPN, vpnctl i CA. Ma publiczny adres albo przekierowany port UDP |
| KOMPUTER ADMINA | Paczka wydania, SSH do serwera, przekazywanie profili |
| KLIENT | Urządzenie użytkownika VPN |

| Konto na SERWERZE | Kto je tworzy | Do czego służy |
|---|---|---|
| `root` | system | Tylko krok 1. Później używaj sudo |
| `vpnadmin` | Ty, w kroku 1 | Logowanie przez SSH i polecenia przez `sudo` |
| `vpn-svc` | instalator | Proces OpenVPN. Nie czyta haseł, sekretów TOTP, bazy ani kluczy |
| `vpn-auth` | instalator | Usługa sprawdzająca logowanie, `vpnctl-authd`. Nie czyta bazy ani kluczy |

Konta `vpn-svc` i `vpn-auth` nie mają hasła, katalogu domowego ani powłoki. Nikt się na nie nie loguje i nie używa się ich ręcznie. Użytkownicy VPN nie mają kont w systemie Linux, istnieją tylko w bazie vpnctl.

W poleceniach zamień `vpn.twojafirma.pl` na adres swojego serwera.

## 1. Konto administratora

Jeśli masz już własne konto z sudo, pomiń ten krok i używaj go zamiast `vpnadmin`. Polecenie `adduser` zapyta o hasło.

**SERWER, root**

```bash
apt update
apt install -y sudo adduser
adduser vpnadmin
usermod -aG sudo vpnadmin
```

Od teraz loguj się jako `vpnadmin`. Zanim zamkniesz sesję roota, sprawdź w drugim oknie, że logowanie i `sudo` działają.

## 2. Pakiety i czas

**SERWER, administrator**

```bash
sudo apt update
sudo apt install -y openvpn easy-rsa openssl python3 libpam-google-authenticator qrencode
timedatectl
```

W wyniku `timedatectl` ma być `System clock synchronized: yes`. Kody TOTP zależą od czasu, więc przy złym zegarze logowanie nie zadziała.

## 3. Paczka wydania

**KOMPUTER ADMINA, zwykły użytkownik** (w katalogu projektu)

```bash
make release
```

**KOMPUTER ADMINA, zwykły użytkownik** (w katalogu projektu)

```bash
scp dist/vpnctl-0.3.0.tar.gz vpnadmin@vpn.twojafirma.pl:
```

Na serwerze policz sumę i porównaj ją z tą, którą wypisał `make release`. Muszą być identyczne.

**SERWER, administrator**

```bash
sha256sum ~/vpnctl-0.3.0.tar.gz
```

Rozpakuj paczkę do katalogu roota. Dzięki temu nikt poza rootem nie zmieni plików, które uruchomi instalator.

**SERWER, administrator**

```bash
sudo tar -C /root --no-same-owner -xzf ~/vpnctl-0.3.0.tar.gz
rm ~/vpnctl-0.3.0.tar.gz
```

## 4. Instalacja

Ustal cztery rzeczy:

- `--remote`: publiczny adres lub nazwa serwera. Trafia do każdego profilu, więc późniejsza zmiana wymaga wydania nowych profili.
- `--port`: port UDP, domyślnie 1194. Dotyczy go ta sama uwaga.
- `--subnet`: podsieć VPN, domyślnie `10.203.47.0/24`. Nie może pokrywać się z siecią firmy ani typowymi sieciami domowymi, np. `192.168.0.0/24` i `192.168.1.0/24`.
- `--route`: sieć firmowa dostępna przez VPN, np. `--route 192.168.10.0/24`. Opcjonalne, można powtórzyć. Zobacz krok 8.

Najpierw kontrola, która niczego nie zmienia:

**SERWER, administrator**

```bash
sudo python3 -I /root/vpnctl-0.3.0/install.py check --remote vpn.twojafirma.pl --local-ca
```

Gdy wypisze `OK     Można instalować.`:

**SERWER, administrator**

```bash
sudo python3 -I /root/vpnctl-0.3.0/install.py install --remote vpn.twojafirma.pl --local-ca
```

Instalator tworzy konta usług, program, konfigurację, **nową CA** i klucze serwera, a potem uruchamia usługi i włącza je przy starcie systemu. Na końcu wszystkie wiersze powinny zaczynać się od `OK`. Kluczy z laboratorium nigdy tu nie przenoś.

## 5. Zapora

**Nie odetnij sobie SSH.** Najpierw dopuść SSH, dopiero potem włącz zaporę. Nie zamykaj bieżącej sesji, dopóki nie zalogujesz się w drugim oknie. Jeśli SSH działa na innym porcie niż 22, zamień `22/tcp` na właściwy.

Jeśli masz już inną zaporę, nie instaluj ufw. Dopuść w niej UDP 1194 i zachowaj regułę dla SSH.

**SERWER, administrator**

```bash
sudo apt install -y ufw
sudo ufw allow 22/tcp
sudo ufw allow 1194/udp
sudo ufw --force enable
sudo ufw status
```

Serwer za routerem wymaga też przekierowania portu UDP 1194 na routerze. U dostawcy chmury otwórz ten port w jego zaporze.

## 6. Kontrola uprawnień

**SERWER, administrator**

```bash
sudo vpnctl doctor
sudo vpnctl audit
sudo stat -c '%U:%G %a %n' /etc/vpnctl /etc/vpnctl/vpnctl.conf /etc/openvpn/server/vpnctl.conf /etc/openvpn/private /etc/openvpn/private/server.key /etc/openvpn/private/tc2-server.key /etc/openvpn/certificates /etc/openvpn/certificates/crl.pem /etc/openvpn/ccd /etc/openvpn/vpnctl-policy /etc/openvpn/vpnctl-policy/devices /etc/openvpn/vpnctl-policy/users /etc/openvpn/vpnctl-policy/settings.json /var/lib/vpnctl /var/lib/vpnctl/vpnctl.db /var/lib/vpnctl/ca /var/lib/vpnctl/ca/private/ca.key /var/lib/vpn-auth /var/lib/vpn-auth/passwords /var/lib/vpn-auth/totp /run/vpnctl/export /opt/vpnctl/lib /usr/local/sbin/vpnctl
```

Porównaj wynik z tabelą:

| Ścieżka | Właściciel:grupa | Tryb | Zawartość |
|---|---|---|---|
| `/etc/vpnctl` | root:root | 700 | Ustawienia |
| `/etc/vpnctl/vpnctl.conf` | root:root | 600 | Jedyny plik ustawień do ręcznej zmiany |
| `/etc/openvpn/server/vpnctl.conf` | root:root | 600 | Konfiguracja OpenVPN, generowana |
| `/etc/openvpn/private` | root:root | 700 | Klucze serwera |
| `/etc/openvpn/private/server.key` | root:root | 600 | Klucz TLS serwera |
| `/etc/openvpn/private/tc2-server.key` | root:root | 600 | Klucz tls-crypt-v2 |
| `/etc/openvpn/certificates` | root:vpn-svc | 750 | Certyfikaty publiczne |
| `/etc/openvpn/certificates/crl.pem` | root:vpn-svc | 640 | Lista odwołanych certyfikatów |
| `/etc/openvpn/ccd` | root:vpn-svc | 750 | Stałe adresy IP |
| `/etc/openvpn/vpnctl-policy` | root:vpn-auth | 750 | Zasady logowania |
| `/etc/openvpn/vpnctl-policy/devices` | root:vpn-auth | 750 | Urządzenia |
| `/etc/openvpn/vpnctl-policy/users` | root:vpn-auth | 750 | Użytkownicy |
| `/etc/openvpn/vpnctl-policy/settings.json` | root:vpn-auth | 640 | Ważność logowania |
| `/var/lib/vpnctl` | root:root | 700 | Dane vpnctl |
| `/var/lib/vpnctl/vpnctl.db` | root:root | 600 | Baza użytkowników, adresów i historii |
| `/var/lib/vpnctl/ca` | root:root | 700 | CA |
| `/var/lib/vpnctl/ca/private/ca.key` | root:root | 600 | **Klucz CA, najważniejszy sekret** |
| `/var/lib/vpn-auth` | root:vpn-auth | 750 | Dane logowania |
| `/var/lib/vpn-auth/passwords` | root:vpn-auth | 750 | Skróty haseł |
| `/var/lib/vpn-auth/totp` | vpn-auth:vpn-auth | 700 | Sekrety TOTP |
| `/run/vpnctl/export` | root:root | 700 | Nowe profile, usuwane po 30 minutach |
| `/opt/vpnctl/lib` | root:root | 755 | Program |
| `/usr/local/sbin/vpnctl` | root:root | 755 | Polecenie |

## 7. Pierwszy użytkownik

Polecenie zapyta o hasło VPN i pokaże kod QR do aplikacji uwierzytelniającej. Użytkownik wpisuje hasło i skanuje kod osobiście. Kod QR jest pokazywany tylko raz. Nie rób mu zdjęć i nie wysyłaj go.

**SERWER, administrator**

```bash
sudo vpnctl add anna --device laptop --auth cert-pass-totp
sudo vpnctl list
```

To samo można zrobić w menu: `sudo vpnctl menu`. Pozostałe metody to `cert`, `cert-pass` i `cert-totp`. Przy `cert` sam plik profilu daje pełny dostęp, więc używaj jej tylko dla urządzeń bez obsługi, np. sond.

Profil leży w katalogu roota. Skopiuj go na swoje konto tylko na czas przekazania:

**SERWER, administrator**

```bash
sudo install -m 600 -o "$USER" -g "$(id -gn)" /run/vpnctl/export/anna-laptop.ovpn ~/
```

**KOMPUTER ADMINA, zwykły użytkownik**

```bash
umask 077
scp vpnadmin@vpn.twojafirma.pl:anna-laptop.ovpn .
ssh vpnadmin@vpn.twojafirma.pl rm anna-laptop.ovpn
```

Przekaż plik użytkownikowi do ręki na nośniku albo szyfrowanym kanałem. Hasła nigdy nie wysyłaj tym samym kanałem. Potem usuń plik ze swojego komputera. Gdy profil zginie lub trafi w obce ręce, wydaj nowy: `sudo vpnctl rekey anna-laptop`. Stary od razu przestanie działać.

**KLIENT, administrator**

```bash
sudo apt install -y openvpn
chmod 600 anna-laptop.ovpn
sudo openvpn --config anna-laptop.ovpn
```

Klient zapyta o login (`anna`), hasło i kod TOTP. Połączenie działa, gdy pojawi się `Initialization Sequence Completed`. Ctrl+C rozłącza. W tym czasie w drugim oknie:

**KLIENT, administrator** (w drugim oknie)

```bash
sudo ping -c 3 10.203.47.1
```

**SERWER, administrator**

```bash
sudo vpnctl sessions
```

## 8. Dostęp do sieci firmowej

Po instalacji klient widzi tylko sam serwer. vpnctl **nie zmienia** zapory, przekazywania pakietów ani NAT. To zadanie administratora sieci. Potrzebne są trzy rzeczy:

1. Trasa u klienta. Podaj `--route` przy instalacji albo ustaw `routes` w `/etc/vpnctl/vpnctl.conf` i zastosuj zmianę poleceniami poniżej.
2. Przekazywanie pakietów na serwerze (`net.ipv4.ip_forward=1`) i reguły zapory. Dopuść konkretne adresy klientów do konkretnych usług, a resztę blokuj. Każde urządzenie ma stały adres, widoczny w `sudo vpnctl list`.
3. Droga powrotna: trasa do podsieci VPN na routerze firmy albo NAT na serwerze.

Zanim zmienisz zaporę, upewnij się, że reguła SSH zostaje, i trzymaj otwartą drugą sesję. Reguła dla SSH w kroku 5 dopuszcza też klientów VPN. Jeśli nie powinni jej używać, ogranicz ją do swoich adresów.

Zastosowanie zmian z sekcji `[network]` lub `[server]`. Rozłącza wszystkich, klienci połączą się ponownie:

**SERWER, administrator**

```bash
sudo sh -c 'umask 077; vpnctl server-config > /root/vpnctl-server.new && cat /root/vpnctl-server.new > /etc/openvpn/server/vpnctl.conf; rm -f /root/vpnctl-server.new'
sudo systemctl restart openvpn-server@vpnctl
```

## 9. Test po restarcie

**SERWER, administrator**

```bash
sudo reboot
```

Po minucie zaloguj się ponownie:

**SERWER, administrator**

```bash
sudo vpnctl doctor
systemctl list-timers --no-pager 'vpnctl-*'
```

Połącz klienta jeszcze raz. Zegar `vpnctl-crl-update` codziennie odświeża CRL, a `vpnctl-export-clean` co 5 minut usuwa stare profile.

## 10. Kopia zapasowa

Kopia zawiera klucz CA, sekrety TOTP i skróty haseł. Dlatego jest szyfrowana. Polecenie zapyta o hasło kopii, przechowuj je osobno.

**SERWER, administrator**

```bash
sudo vpnctl audit
sudo flock /run/vpnctl/lock tar -C / -czf - etc/vpnctl etc/openvpn/server/vpnctl.conf etc/openvpn/ccd etc/openvpn/certificates etc/openvpn/private etc/openvpn/vpnctl-policy var/lib/vpnctl var/lib/vpn-auth | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -out ~/vpnctl-kopia.enc
sha256sum ~/vpnctl-kopia.enc
```

**KOMPUTER ADMINA, zwykły użytkownik**

```bash
umask 077
scp vpnadmin@vpn.twojafirma.pl:vpnctl-kopia.enc .
sha256sum vpnctl-kopia.enc
```

Kopię rób po każdej zmianie użytkowników i trzymaj poza serwerem.

### Odtworzenie

**Uwaga: starsza kopia przywraca też dostęp odebrany po jej wykonaniu.** Po odtworzeniu ponownie zablokuj lub usuń takie osoby. Na nowym serwerze najpierw wykonaj kroki 1–4. Dotychczasowe dane trafią do `/root/vpnctl-przed-odtworzeniem`.

**SERWER, administrator**

```bash
sudo systemctl stop openvpn-server@vpnctl vpnctl-authd.socket vpnctl-authd.service vpnctl-crl-update.timer vpnctl-export-clean.timer
sudo mkdir -m 700 /root/vpnctl-przed-odtworzeniem
sudo mkdir /root/vpnctl-przed-odtworzeniem/etc /root/vpnctl-przed-odtworzeniem/openvpn /root/vpnctl-przed-odtworzeniem/lib
sudo mv /etc/vpnctl /root/vpnctl-przed-odtworzeniem/etc/
sudo mv /etc/openvpn/ccd /etc/openvpn/certificates /etc/openvpn/private /etc/openvpn/vpnctl-policy /root/vpnctl-przed-odtworzeniem/openvpn/
sudo mv /var/lib/vpnctl /var/lib/vpn-auth /root/vpnctl-przed-odtworzeniem/lib/
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in ~/vpnctl-kopia.enc | sudo tar -C / -xpzf -
sudo systemctl start vpnctl-authd.socket vpnctl-crl-update.timer vpnctl-export-clean.timer openvpn-server@vpnctl
sudo vpnctl crl update
sudo vpnctl audit
```

## 11. Aktualizacja i cofnięcie

Zrób kopię zapasową, przenieś nową paczkę jak w kroku 3 i uruchom jej instalator bez dodatkowych opcji:

**SERWER, administrator**

```bash
sudo python3 -I /root/vpnctl-0.3.0/install.py install
sudo vpnctl audit
```

Instalator wymienia program, a ustawienia, CA i użytkowników zostawia. Trwające połączenia działają dalej, ale osoby z hasłem lub TOTP zalogują się ponownie przy najbliższej renegocjacji, czyli w ciągu godziny.

Powrót do poprzedniej wersji to uruchomienie instalatora z poprzedniej paczki. Jeśli nowsza wersja zmieniła format danych, odtwórz też kopię zapasową.

## 12. Wyłączenie VPN

To polecenie od razu rozłącza wszystkich i wyłącza usługi. Danych nie usuwa. Ponowne włączenie: instalator z kroku 11.

**SERWER, administrator**

```bash
sudo systemctl disable --now openvpn-server@vpnctl vpnctl-authd.socket vpnctl-authd.service vpnctl-crl-update.timer vpnctl-export-clean.timer
sudo ufw delete allow 1194/udp
```

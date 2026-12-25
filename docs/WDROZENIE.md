# Wdrożenie vpnctl na serwerze

> **Instalujesz pierwszy raz?** Zacznij od [Startu](START.md). Są tam dwie krótkie, osobne instrukcje. Ta strona to pełny opis ze szczegółami: kopie, aktualizacje, uprawnienia.
>
> **Konta:** `vpnadmin` i `vpnca` to tylko przykładowe nazwy. Jeśli masz już konto z `sudo`, używaj go i nie zakładaj nowych.

Od czystej instalacji Debiana 13 albo Ubuntu 24.04 do pierwszego połączonego klienta. Polecenia wykonuj po kolei. Przed każdym blokiem podano maszynę i konto. Bloki z dopiskiem „wariant osobny” albo „wariant lokalny” dotyczą tylko tego wariantu.

## Zanim wdrożysz

vpnctl 0.6.0 przeszedł testy w kontenerach. Zacznij od pilotażu z kilkoma osobami. Nie sprawdzono jeszcze:

- **Aplikacji OpenVPN Connect** na Windows, Androidzie i iOS. Testowano tylko klienta OpenVPN na Linuksie.
- **Pracy poza kontenerem:** prawdziwego routera i zapory dostawcy, startu fizycznej maszyny, dużej liczby klientów, IPv6.

vpnctl niczego nie wysyła: ani profili, ani kodów, ani powiadomień.

Aktualizacja z 0.4.0 niczego nie zmienia w działaniu sieci. Nowe funkcje z kroku 9 włączasz sam. Po aktualizacji z 0.5.0 ustawienia zostają, ale zapora pilnuje już każdego urządzenia osobno: klient `split` nie wyjdzie do internetu przez serwer, nawet z ręcznie dodaną trasą.

## Wybierz miejsce CA

CA podpisuje certyfikaty. Kto ma jej klucz i hasło, może wystawiać dostęp do VPN.

| | Osobna maszyna, zalecane | Ten sam serwer |
|---|---|---|
| Włamanie na serwer VPN | Klucz CA bezpieczny. Po odbudowie serwera dotychczasowe profile mogą działać dalej | Klucz CA uznaj za przejęty. Potrzebna nowa CA i nowe profile dla wszystkich |
| Hasło CA | Wpisywane na maszynie CA | Wpisywane na serwerze, więc włamywacz z rootem może je podejrzeć |
| Dodanie urządzenia | Trzy kroki na dwóch maszynach | Jedno polecenie |
| Odebranie dostępu | Od razu | Od razu |
| Dodatkowy sprzęt | Komputer lub maszyna wirtualna, włączana do podpisów | Brak |

Wariant wybierasz przy instalacji. Późniejsza zmiana wymaga nowej CA i nowych profili, zobacz krok 14.

## Maszyny i konta

| Maszyna | Do czego służy |
|---|---|
| SERWER | OpenVPN i vpnctl. Ma publiczny adres albo przekierowany port UDP |
| MASZYNA CA | Tylko w wariancie osobnym. Klucz CA i podpisy. Debian lub Ubuntu, nic na niej nie nasłuchuje |
| KOMPUTER ADMINA | Paczka wydania, SSH do serwera, przekazywanie profili |
| KLIENT | Urządzenie użytkownika VPN |

| Konto | Gdzie | Kto je tworzy | Do czego służy |
|---|---|---|---|
| `root` | SERWER, MASZYNA CA | system | Tylko krok 1. Później na serwerze używaj sudo |
| `vpnadmin` | SERWER | Ty, w kroku 1 | Logowanie przez SSH i polecenia przez `sudo` |
| `vpnca` | MASZYNA CA | Ty, w kroku 1 | Klucz CA i podpisy. Bez sudo |
| `vpn-svc` | SERWER | instalator | Proces OpenVPN. Nie czyta haseł, sekretów TOTP, bazy ani kluczy |
| `vpn-auth` | SERWER | instalator | Usługa sprawdzająca logowanie, `vpnctl-authd`. Nie czyta bazy ani kluczy |

Konta `vpn-svc` i `vpn-auth` nie mają hasła, katalogu domowego ani powłoki. Nikt się na nie nie loguje. Użytkownicy VPN nie mają kont w systemie Linux, istnieją tylko w bazie vpnctl.

W poleceniach zamień `vpn.twojafirma.pl` na adres swojego serwera.

## 1. Konta

Jeśli masz już własne konto z sudo na serwerze, używaj go zamiast `vpnadmin`. Polecenie `adduser` zapyta o hasło.

**SERWER, root**

```bash
apt update
apt install -y sudo adduser
adduser vpnadmin
usermod -aG sudo vpnadmin
```

Od teraz loguj się jako `vpnadmin`. Zanim zamkniesz sesję roota, sprawdź w drugim oknie, że logowanie i `sudo` działają.

**MASZYNA CA, root** (wariant osobny)

```bash
apt update
apt install -y adduser openssl python3 openssh-client
adduser vpnca
```

Dalej pracuj na niej jako `vpnca`. Zaszyfruj jej dysk, nie instaluj na niej serwera SSH i wyłączaj ją, gdy nie podpisujesz.

### SSH tylko z kluczem

Utwórz klucz i wgraj go na serwer. Podaj hasło klucza. Jeśli masz już klucz, pomiń pierwsze polecenie.

**KOMPUTER ADMINA, zwykły użytkownik**

```bash
ssh-keygen -t ed25519
ssh-copy-id vpnadmin@vpn.twojafirma.pl
```

**MASZYNA CA, vpnca** (wariant osobny)

```bash
ssh-keygen -t ed25519
ssh-copy-id vpnadmin@vpn.twojafirma.pl
```

Jeśli `ssh-copy-id` kończy się błędem `Permission denied (publickey)`, dostawca wyłączył już hasła. Dopisz wtedy zawartość `~/.ssh/id_ed25519.pub` do `/home/vpnadmin/.ssh/authorized_keys` przez konto, na które masz dostęp. Katalog `.ssh` i plik mają należeć do `vpnadmin`, z prawami 700 i 600.

Sprawdź logowanie kluczem z każdej z tych maszyn. Ma wypisać `klucz działa`. Jeśli nie wypisze, nie idź dalej.

**KOMPUTER ADMINA, zwykły użytkownik**

```bash
ssh -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no vpnadmin@vpn.twojafirma.pl echo klucz działa
```

**MASZYNA CA, vpnca** (wariant osobny)

```bash
ssh -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no vpnadmin@vpn.twojafirma.pl echo klucz działa
```

Teraz wyłącz hasła i logowanie roota. **Nie zamykaj tej sesji.** `sshd -t` przerwie polecenie, jeśli konfiguracja jest błędna, i nic się nie zmieni.

**SERWER, administrator**

```bash
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' | sudo tee /etc/ssh/sshd_config.d/00-tylko-klucz.conf
sudo sshd -t && sudo systemctl reload ssh
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) no'
```

Mają się pojawić trzy wiersze. Zaloguj się w nowym oknie. Dopiero gdy to działa, zamknij starą sesję. Gdyby nie działało, w starej sesji wykonaj `sudo rm /etc/ssh/sshd_config.d/00-tylko-klucz.conf` i `sudo systemctl reload ssh`.

Zachowaj też drugą drogę na serwer, np. konsolę u dostawcy.

## 2. Pakiety i czas

**SERWER, administrator**

```bash
sudo apt update
sudo apt install -y openvpn openssl python3 libpam-google-authenticator qrencode nftables
timedatectl
```

W wyniku `timedatectl` ma być `System clock synchronized: yes`. Od czasu zależą kody TOTP. W wariancie osobnym sprawdź też zegar maszyny CA: różnica kilku minut powoduje odrzucenie certyfikatów.

## 3. Podpisana paczka wydania

Klucz podpisu tworzysz raz. Polecenie zapyta o hasło. Klucz zostaje w `~/.config/vpnctl-release`, poza repozytorium. Zrób jego kopię.

**KOMPUTER ADMINA, zwykły użytkownik** (w katalogu projektu)

```bash
make release-key
```

**KOMPUTER ADMINA, zwykły użytkownik** (w katalogu projektu)

```bash
make release
```

**KOMPUTER ADMINA, zwykły użytkownik** (w katalogu projektu)

```bash
scp dist/release.pub dist/vpnctl-0.6.0.tar.gz dist/vpnctl-0.6.0.tar.gz.sig vpnadmin@vpn.twojafirma.pl:
```

**SERWER, administrator**

```bash
sha256sum release.pub
openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in vpnctl-0.6.0.tar.gz -sigfile vpnctl-0.6.0.tar.gz.sig
```

Suma `release.pub` musi być identyczna z tą, którą wypisał `make release`. Drugie polecenie ma wypisać `Signature Verified Successfully`. Dopiero wtedy rozpakuj paczkę do katalogu roota, żeby nikt poza rootem nie zmienił plików instalatora.

**SERWER, administrator**

```bash
sudo tar -C /root --no-same-owner -xzf vpnctl-0.6.0.tar.gz
```

Maszyna CA pobiera te same pliki z serwera. Tu też porównaj sumę i wynik sprawdzenia podpisu, zanim rozpakujesz.

**MASZYNA CA, vpnca** (wariant osobny)

```bash
scp vpnadmin@vpn.twojafirma.pl:release.pub vpnadmin@vpn.twojafirma.pl:vpnctl-0.6.0.tar.gz vpnadmin@vpn.twojafirma.pl:vpnctl-0.6.0.tar.gz.sig .
sha256sum release.pub
openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in vpnctl-0.6.0.tar.gz -sigfile vpnctl-0.6.0.tar.gz.sig
```

**MASZYNA CA, vpnca** (wariant osobny)

```bash
tar -xzf vpnctl-0.6.0.tar.gz
```

Maszyna CA łączy się tylko wychodząco. Jeśli ma być całkiem bez sieci, przenoś wszystkie pliki na nośniku USB, polecenia pozostają takie same.

## 4. Instalacja

Ustal:

- `--remote`: publiczny adres lub nazwa serwera. Trafia do każdego profilu, więc późniejsza zmiana wymaga wydania nowych profili.
- `--port`: port UDP, domyślnie 1194. Dotyczy go ta sama uwaga.
- `--subnet`: podsieć VPN, domyślnie `10.203.47.0/24`. Nie może pokrywać się z siecią firmy ani typowymi sieciami domowymi, np. `192.168.0.0/24` i `192.168.1.0/24`.

Sieć firmową, DNS i tryb ruchu ustawisz w kroku 9.

Najpierw kontrola, która niczego nie zmienia. Ma wypisać `OK     Można instalować.`

**SERWER, administrator** (wariant osobny)

```bash
sudo python3 -I /root/vpnctl-0.6.0/install.py check --remote vpn.twojafirma.pl --ca separate --release-key release.pub
```

**SERWER, administrator** (wariant osobny)

```bash
sudo python3 -I /root/vpnctl-0.6.0/install.py install --remote vpn.twojafirma.pl --ca separate --release-key release.pub
```

W wariancie lokalnym instalator zapyta o nowe hasło CA, co najmniej 14 znaków. Zapisz je w menedżerze haseł, nie na serwerze. Bez niego nie dodasz urządzenia.

**SERWER, administrator** (wariant lokalny)

```bash
sudo python3 -I /root/vpnctl-0.6.0/install.py check --remote vpn.twojafirma.pl --ca local --release-key release.pub
```

**SERWER, administrator** (wariant lokalny)

```bash
sudo python3 -I /root/vpnctl-0.6.0/install.py install --remote vpn.twojafirma.pl --ca local --release-key release.pub
```

Instalator tworzy konta usług, program, konfigurację i klucze serwera, a usługi włącza przy starcie systemu. W wariancie lokalnym wszystkie wiersze na końcu mają zaczynać się od `OK`. W osobnym serwer czeka jeszcze na certyfikat z kroku 5.

## 5. CA na osobnej maszynie

Ten krok pomiń w wariancie lokalnym.

Utwórz CA. Hasło ma co najmniej 14 znaków. Bez niego i bez kopii katalogu `~/vpnctl-ca` nie wydasz już żadnego certyfikatu.

**MASZYNA CA, vpnca** (wariant osobny)

```bash
vpnctl-0.6.0/vpnctl-ca init
```

Przygotuj żądanie. Nie zawiera sekretów.

**SERWER, administrator** (wariant osobny)

```bash
sudo vpnctl ca export > zadanie.json
```

Podpisz je. Program pokaże listę, sprawdź ją przed potwierdzeniem. `--allow-server` podaj tylko tutaj i przy wymianie certyfikatu serwera.

**MASZYNA CA, vpnca** (wariant osobny)

```bash
scp vpnadmin@vpn.twojafirma.pl:zadanie.json .
vpnctl-0.6.0/vpnctl-ca sign zadanie.json --out odpowiedz.json --allow-server
scp odpowiedz.json vpnadmin@vpn.twojafirma.pl:
rm zadanie.json odpowiedz.json
```

Pierwszy import pokaże odcisk CA. Porównaj go z ekranem maszyny CA, wszystkie znaki.

**SERWER, administrator** (wariant osobny)

```bash
sudo vpnctl ca import odpowiedz.json
sudo vpnctl doctor
```

## 6. Zapora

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

Jeśli łączysz się ze stałego adresu, ogranicz SSH do niego. Zamiast `ADRES_ADMINA` wpisz adres, z którego serwer widzi Twój komputer. Pokaże go polecenie `who` w sesji SSH. Bez stałego adresu pomiń ten fragment: logowanie i tak wymaga klucza.

**SERWER, administrator**

```bash
sudo ufw allow from ADRES_ADMINA to any port 22 proto tcp
```

W wariancie osobnym dodaj też adres maszyny CA:

**SERWER, administrator** (wariant osobny)

```bash
sudo ufw allow from ADRES_CA to any port 22 proto tcp
```

Usuń ogólną regułę. Potem, przed zamknięciem sesji, zaloguj się w nowym oknie. Jeśli się nie uda, przywróć ją przez `sudo ufw allow 22/tcp`.

**SERWER, administrator**

```bash
sudo ufw delete allow 22/tcp
sudo ufw status
```

**KOMPUTER ADMINA, zwykły użytkownik**

```bash
ssh vpnadmin@vpn.twojafirma.pl echo SSH działa
```

Serwer za routerem wymaga też przekierowania portu UDP 1194 na routerze. U dostawcy chmury otwórz ten port w jego zaporze.

## 7. Kontrola uprawnień

**SERWER, administrator**

```bash
sudo vpnctl doctor
sudo vpnctl audit
sudo stat -c '%U:%G %a %n' /etc/vpnctl /etc/vpnctl/vpnctl.conf /etc/vpnctl/release.pub /etc/openvpn/server/vpnctl.conf /etc/openvpn/private /etc/openvpn/private/server.key /etc/openvpn/private/tc2-server.key /etc/openvpn/certificates /etc/openvpn/certificates/crl.pem /etc/openvpn/ccd /etc/openvpn/vpnctl-policy /etc/openvpn/vpnctl-policy/devices /etc/openvpn/vpnctl-policy/users /etc/openvpn/vpnctl-policy/settings.json /var/lib/vpnctl /var/lib/vpnctl/vpnctl.db /var/lib/vpnctl/pending /var/lib/vpn-auth /var/lib/vpn-auth/passwords /var/lib/vpn-auth/totp /run/vpnctl/export /run/vpnctl-monitor /run/vpnctl-monitor/status.json /opt/vpnctl/releases /usr/local/sbin/vpnctl
```

**SERWER, administrator** (wariant lokalny)

```bash
sudo stat -c '%U:%G %a %n' /var/lib/vpnctl/ca /var/lib/vpnctl/ca/ca.key
```

**MASZYNA CA, vpnca** (wariant osobny)

```bash
stat -c '%U:%G %a %n' /home/vpnca/vpnctl-ca /home/vpnca/vpnctl-ca/ca.key
```

Porównaj wynik z tabelą:

| Ścieżka | Właściciel:grupa | Tryb | Zawartość |
|---|---|---|---|
| `/etc/vpnctl` | root:root | 700 | Ustawienia |
| `/etc/vpnctl/vpnctl.conf` | root:root | 600 | Jedyny plik ustawień do ręcznej zmiany |
| `/etc/vpnctl/release.pub` | root:root | 644 | Klucz do sprawdzania podpisu aktualizacji |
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
| `/var/lib/vpnctl/pending` | root:root | 700 | Klucze i TOTP czekające na podpis lub potwierdzenie |
| `/var/lib/vpn-auth` | root:vpn-auth | 750 | Dane logowania |
| `/var/lib/vpn-auth/passwords` | root:vpn-auth | 750 | Skróty haseł |
| `/var/lib/vpn-auth/totp` | vpn-auth:vpn-auth | 700 | Sekrety TOTP |
| `/run/vpnctl/export` | root:root | 700 | Nowe profile i pliki TOTP, usuwane po 30 minutach |
| `/run/vpnctl-monitor` | root:vpnctl-monitor | 750 | Wynik kontroli stanu |
| `/run/vpnctl-monitor/status.json` | root:vpnctl-monitor | 640 | Wynik dla monitoringu, bez sekretów |
| `/opt/vpnctl/releases` | root:root | 755 | Program, obecna i poprzednia wersja |
| `/usr/local/sbin/vpnctl` | root:root | 755 | Polecenie |
| `/var/lib/vpnctl/ca` | root:root | 700 | CA, wariant lokalny |
| `/var/lib/vpnctl/ca/ca.key` | root:root | 600 | **Klucz CA, zaszyfrowany**, wariant lokalny |
| `/home/vpnca/vpnctl-ca` | vpnca:vpnca | 700 | CA na maszynie CA, wariant osobny |
| `/home/vpnca/vpnctl-ca/ca.key` | vpnca:vpnca | 600 | **Klucz CA, zaszyfrowany**, wariant osobny |

## 8. Pierwsi użytkownicy

Metody logowania: `cert`, `cert-pass`, `cert-totp` i `cert-pass-totp`. Przy `cert` sam plik profilu daje pełny dostęp, więc używaj jej tylko dla urządzeń bez obsługi, np. sond. Wszystko z tego kroku można też zrobić w menu: `sudo vpnctl menu`.

### Osoba na miejscu

Polecenie zapyta o hasło VPN i pokaże kod QR. Użytkownik sam wpisuje hasło i skanuje kod. W wariancie lokalnym padnie też pytanie o hasło CA.

**SERWER, administrator**

```bash
sudo vpnctl add anna --device laptop --auth cert-pass-totp
```

### Osoba zdalna

Kod QR trafia do osobnego pliku. Do czasu potwierdzenia logowanie jest zablokowane.

**SERWER, administrator**

```bash
sudo vpnctl add piotr --device laptop --auth cert-pass-totp --totp-file png
sudo install -m 600 -o "$USER" -g "$(id -gn)" /run/vpnctl/export/piotr-totp.png ~/
```

### Podpis

W wariancie osobnym profile powstają po podpisie. Tak samo podpisujesz każdą późniejszą zmianę. W wariancie lokalnym profile są już gotowe.

**SERWER, administrator** (wariant osobny)

```bash
sudo vpnctl ca export > zadanie.json
```

**MASZYNA CA, vpnca** (wariant osobny)

```bash
scp vpnadmin@vpn.twojafirma.pl:zadanie.json .
vpnctl-0.6.0/vpnctl-ca sign zadanie.json --out odpowiedz.json
scp odpowiedz.json vpnadmin@vpn.twojafirma.pl:
rm zadanie.json odpowiedz.json
```

**SERWER, administrator** (wariant osobny)

```bash
sudo vpnctl ca import odpowiedz.json
rm zadanie.json odpowiedz.json
```

### Przekazanie profilu

Profile leżą w katalogu roota i znikają po 30 minutach. Skopiuj je na swoje konto tylko na czas przekazania:

**SERWER, administrator**

```bash
sudo install -m 600 -o "$USER" -g "$(id -gn)" /run/vpnctl/export/anna-laptop.ovpn /run/vpnctl/export/piotr-laptop.ovpn ~/
```

**KOMPUTER ADMINA, zwykły użytkownik**

```bash
umask 077
scp vpnadmin@vpn.twojafirma.pl:anna-laptop.ovpn vpnadmin@vpn.twojafirma.pl:piotr-laptop.ovpn vpnadmin@vpn.twojafirma.pl:piotr-totp.png .
ssh vpnadmin@vpn.twojafirma.pl rm anna-laptop.ovpn piotr-laptop.ovpn piotr-totp.png
```

**Użyj trzech różnych dróg:** profil np. szyfrowanym udziałem, kod QR szyfrowanym komunikatorem, hasło przez telefon. Kto przechwyci jedną, nie zaloguje się. Potem usuń pliki ze swojego komputera.

Gdy osoba zdalna zeskanuje kod, poproś ją przez telefon o aktualne 6 cyfr i podaj je w ciągu 2 minut:

**SERWER, administrator**

```bash
sudo vpnctl mfa confirm piotr
```

### Połączenie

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

### Późniejsze zmiany

| Sytuacja | Polecenie | Kiedy stary profil przestaje działać |
|---|---|---|
| Zgubione lub skradzione urządzenie | `sudo vpnctl rekey anna-laptop --lost` | Od razu, przed podpisem |
| Planowa wymiana klucza | `sudo vpnctl rekey anna-laptop` | Po imporcie z CA, w wariancie lokalnym od razu |
| Inna metoda logowania | `sudo vpnctl auth set anna-laptop cert-pass` | Po imporcie z CA, w wariancie lokalnym od razu |
| Odejście pracownika | `sudo vpnctl user remove anna` | Od razu |
| Nowy telefon z TOTP, osoba zdalna | `sudo vpnctl mfa reset anna --file png` | Profil zostaje, logowanie czeka na `mfa confirm` |

W wariancie osobnym po tych zmianach wykonaj podpis. Gdy maszyna CA jest niedostępna, odebranie dostępu i tak działa od razu, a unieważnienie certyfikatu czeka. Pokazuje to `sudo vpnctl ca status`.

## 9. Sieć firmowa, DNS i cały ruch przez VPN

Po instalacji klient widzi tylko sam serwer. Resztę ustawiasz tutaj. Profile zostają te same: klient dostaje ustawienia z serwera przy łączeniu.

| Tryb | Co idzie przez VPN | Kiedy |
|---|---|---|
| `split`, domyślny | Sieci firmowe i zapytania DNS | Internet pracownika działa z pominięciem firmy |
| `full` | Cały ruch IPv4. IPv6 jest zatrzymany | Internet z adresu firmy, ochrona w obcych sieciach Wi-Fi |

Podaj własną sieć firmową i serwer DNS zamiast przykładowych. Polecenie wypisze skutki i zapyta o zgodę. Zmiana sieci firmowych rozłącza wszystkich, inne ustawienia tylko urządzenia, których dotyczą. Klienci łączą się ponownie sami.

**SERWER, administrator**

```bash
sudo vpnctl network set --routes 10.20.0.0/16 --dns 10.20.0.53 --domain firma.lan
```

vpnctl sam włącza przekazywanie pakietów i NAT, więc na routerze firmy nie trzeba dodawać tras. Jeśli używasz ufw z kroku 6, dopuść w nim ruch z VPN. Bez tego klienci nie dotrą dalej niż do serwera.

**SERWER, administrator**

```bash
sudo ufw route allow in on tun-vpnctl
sudo vpnctl doctor
```

Przy innej zaporze, np. Dockerze, `doctor` pokaże właściwe polecenie.

### Każdy klient inaczej

Powyższe ustawienia są domyślne i dotyczą wszystkich. Każde urządzenie może mieć własne. W tym przykładzie Anna ma cały ruch przez VPN, a Piotr tylko jedną, wskazaną sieć:

**SERWER, administrator**

```bash
sudo vpnctl network device anna-laptop full
sudo vpnctl network device piotr-laptop split --routes 10.20.5.0/24 --dns 10.20.5.53
sudo vpnctl list
```

Ostatnia kolumna listy pokazuje, dokąd urządzenie dociera i czy to ustawienie jest własne, czy domyślne. Zmiana rozłącza najwyżej to jedno urządzenie. Klient sam łączy się ponownie, z tym samym profilem.

To samo podasz od razu przy dodawaniu, np. `sudo vpnctl add ewa --device laptop --auth cert-pass --traffic full` albo `... --routes 10.20.5.0/24`. Menu pyta o to przy dodawaniu, a późniejsza zmiana jest w pozycji „Sieć jednego urządzenia”.

Serwer pilnuje tych ustawień w zaporze, po stałym adresie urządzenia. Ręczne dodanie trasy na laptopie nic nie daje.

| Potrzeba | Polecenie |
|---|---|
| Sprawdzić skutki bez zmian | dodaj `--dry-run` |
| Cały ruch przez VPN dla wszystkich bez własnych ustawień | `sudo vpnctl network set --traffic full` |
| Zobaczyć ustawienia jednego urządzenia | `sudo vpnctl network device anna-laptop` |
| Przywrócić urządzeniu ustawienia domyślne | `sudo vpnctl network device anna-laptop default` |
| Przywrócić domyślną tylko listę sieci albo DNS | `sudo vpnctl network device piotr-laptop --routes default` |
| Usunąć DNS | `sudo vpnctl network set --dns none --domain none` |
| Własna zapora i NAT zamiast vpnctl | `sudo vpnctl network set --nat off` |
| Wrócić do ustawień domyślnych | `sudo vpnctl network reset` |

Domyślne sieci, DNS i tryb podasz też przy instalacji: `--route`, `--dns`, `--domain`, `--traffic full`.

**Co wolno urządzeniu, gdy NAT robi vpnctl:**

- jego sieci w całości, a jego serwery DNS spoza nich tylko na porcie 53,
- internet tylko w trybie `full`,
- nic więcej: inne sieci prywatne, adresy `169.254.*` i pozostali klienci VPN są zablokowani.

Przy `--nat off` vpnctl niczego nie blokuje. Wtedy ustawienia urządzenia to tylko trasy, a dostęp ogranicza Twoja zapora.

Usługi na samym serwerze, w tym SSH, chroni zapora z kroku 6. Żeby ograniczyć dostęp do konkretnych serwerów, podaj ich adresy zamiast całej sieci, np. `--routes 10.20.0.10/32 10.20.0.15/32`. W firmie wszyscy klienci są widoczni pod adresem serwera VPN.

### Konflikt z siecią domową

Gdy firma ma sieć `192.168.0.0/24`, `192.168.1.0/24` albo inną popularną, pracownik z taką samą siecią w domu nie dotrze do części firmowych adresów. vpnctl ostrzega przed tym, ale tego nie naprawi. Rozwiązaniem jest zmiana adresów w firmie, np. na `10.83.0.0/16`.

### Ograniczenia po stronie klienta

- **Rozłączenie VPN:** ruch wraca wtedy do zwykłej sieci. Serwer nie może temu zapobiec. Blokadę ustawia się w systemie, np. na Androidzie „Blokuj połączenia bez VPN”.
- **Sieć lokalna:** w trybie `full` drukarka i inne urządzenia w domu nadal są dostępne.
- **DNS na Linuksie:** OpenVPN 2.7 ustawia go sam. OpenVPN 2.6 uruchamiany z terminala tego nie robi. Użyj NetworkManagera albo pakietu `openvpn-systemd-resolved`. System może nadal pytać także dotychczasowy DNS.
- **IPv6 na Linuksie:** jeśli jest całkiem wyłączony w systemie, klient w trybie `full` kończy pracę z błędem `can't add IPv6`. Dopisz w jego profilu wiersz `pull-filter ignore "ifconfig-ipv6"`.
- **Windows, Android, iOS:** ustawienia są zgodne z dokumentacją OpenVPN, ale nie sprawdzono ich na tych systemach. W pilotażu sprawdź adres na stronie typu „jaki mam adres IP”, także IPv6.

## 10. Test po restarcie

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

Połącz klienta jeszcze raz.

## 11. Terminy i alarmy

**Nowa lista CRL co najmniej raz na 3 miesiące.** Lista mówi serwerowi, które certyfikaty są unieważnione. Jest ważna 180 dni i odnawia się przy każdym podpisie. Po terminie serwer odrzuci wszystkie nowe połączenia. Nic nie podpisuje jej samo, bo wymagałoby to zapisania hasła CA na serwerze.

W wariancie osobnym wykonaj podpis z kroku 8, nawet gdy nie ma zmian. W lokalnym:

**SERWER, administrator** (wariant lokalny)

```bash
sudo vpnctl ca sign
```

Co 15 minut serwer sprawdza terminy i usługi. Ostrzeżenie o CRL i certyfikacie serwera pojawia się 30 dni przed końcem, o CA 180 dni, o certyfikatach użytkowników 7 dni. Widać je przy każdym poleceniu `vpnctl` i tutaj:

**SERWER, administrator**

```bash
sudo vpnctl monitor
systemctl --failed --no-pager
```

Nikt nie dostanie wiadomości sam z siebie. Podłącz plik `/run/vpnctl-monitor/status.json` do swojego monitoringu: dodaj jego konto do grupy `vpnctl-monitor` i sprawdzaj pole `ok` oraz wiek `generated_at`. Bez monitoringu zaglądaj na serwer raz w tygodniu.

Certyfikat serwera jest ważny 825 dni. Nowy wydaje `sudo vpnctl ca renew-server`, potem podpis z `--allow-server` w wariancie osobnym i restart OpenVPN.

## 12. Kopia zapasowa

Kopia serwera zawiera sekrety TOTP i skróty haseł, a w wariancie lokalnym także zaszyfrowany klucz CA. Polecenie zapyta o hasło kopii, przechowuj je osobno.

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

Kopię CA zrób na nośnik, który trzymasz osobno:

**MASZYNA CA, vpnca** (wariant osobny)

```bash
tar -czf - vpnctl-ca | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -out vpnctl-ca-kopia.enc
```

Kopię rób po każdej zmianie użytkowników i trzymaj poza serwerem.

### Odtworzenie

**Uwaga: starsza kopia przywraca też dostęp odebrany po jej wykonaniu.** Po odtworzeniu ponownie zablokuj lub usuń takie osoby. Na nowym serwerze najpierw wykonaj kroki 1–4. Dotychczasowe dane trafią do `/root/vpnctl-przed-odtworzeniem`.

**SERWER, administrator**

```bash
sudo systemctl stop openvpn-server@vpnctl vpnctl-authd.socket vpnctl-authd.service vpnctl-monitor.timer vpnctl-export-clean.timer
sudo mkdir -m 700 /root/vpnctl-przed-odtworzeniem
sudo mkdir /root/vpnctl-przed-odtworzeniem/etc /root/vpnctl-przed-odtworzeniem/openvpn /root/vpnctl-przed-odtworzeniem/lib
sudo mv /etc/vpnctl /root/vpnctl-przed-odtworzeniem/etc/
sudo mv /etc/openvpn/ccd /etc/openvpn/certificates /etc/openvpn/private /etc/openvpn/vpnctl-policy /root/vpnctl-przed-odtworzeniem/openvpn/
sudo mv /var/lib/vpnctl /var/lib/vpn-auth /root/vpnctl-przed-odtworzeniem/lib/
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in ~/vpnctl-kopia.enc | sudo tar -C / -xpzf -
sudo systemctl start vpnctl-authd.socket vpnctl-monitor.timer vpnctl-export-clean.timer openvpn-server@vpnctl
sudo vpnctl audit
```

Na koniec odśwież CRL jak w kroku 11.

## 13. Aktualizacja i wycofanie

Zrób kopię zapasową. Zbuduj nową paczkę (`make release`) i prześlij ją z podpisem na serwer. Klucza publicznego już nie przesyłaj. Podpis sprawdza zainstalowany program, więc paczki nie rozpakowuj. W poleceniu podaj numer nowej wersji zamiast `NOWA`:

**SERWER, administrator**

```bash
sudo /opt/vpnctl/current/install.py upgrade vpnctl-NOWA.tar.gz
sudo vpnctl audit
```

Użytkownicy, blokady i ustawienia zostają. Trwające połączenia działają dalej. Jeśli zmieniła się usługa logowania, osoby z hasłem lub TOTP zalogują się ponownie w ciągu godziny. Gdy nowa wersja nie działa, program sam wraca do poprzedniej.

Ręczny powrót do poprzedniej wersji:

**SERWER, administrator**

```bash
sudo /opt/vpnctl/current/install.py rollback
sudo vpnctl audit
```

Wycofanie zmienia tylko program. Blokady i unieważnienia założone po aktualizacji zostają. Jeśli nowa wersja zmieniła format bazy, wycofanie odmówi i niczego nie zmieni. Do 0.4.0 wrócisz dopiero po `sudo vpnctl network reset`, bo ta wersja nie zna ustawień z kroku 9. Do 0.5.0 wrócisz, gdy żadne urządzenie nie ma własnych sieci ani DNS.

W wariancie osobnym nową paczkę rozpakuj też na maszynie CA, po sprawdzeniu podpisu jak w kroku 3. Katalog `~/vpnctl-ca` zostaje bez zmian.

## 14. Przejście z CA lokalnej na osobną

Klucz lokalnej CA był na serwerze, więc nie wolno go przenieść. Powstaje nowa CA, a **każdy użytkownik dostaje nowy profil, hasło i kod TOTP**. Zaplanuj przerwę.

1. Zapisz listę urządzeń i adresów: `sudo vpnctl list`. Zrób kopię zapasową z kroku 12.
2. Zatrzymaj usługi i przenieś dane tak jak w „Odtworzeniu”, ale bez rozpakowania kopii i bez ponownego startu.
3. Przygotuj maszynę CA i zainstaluj vpnctl od kroku 3 z `--ca separate`.
4. Dodaj urządzenia z dotychczasowymi adresami, np. `sudo vpnctl add anna --device laptop --auth cert-pass-totp --ip 10.203.47.10`. Potem podpis i przekazanie z kroku 8.
5. Gdy wszyscy działają, usuń stary klucz: `sudo rm -r /root/vpnctl-przed-odtworzeniem` oraz stare kopie zapasowe.

Stare profile przestają działać w chwili instalacji nowej CA.

## 15. Wyłączenie VPN

To polecenie od razu rozłącza wszystkich i wyłącza usługi. Usuwa też reguły NAT i przekazywanie pakietów, jeśli włączył je vpnctl. Danych nie usuwa. Ponowne włączenie: `sudo /opt/vpnctl/current/install.py install`, `sudo vpnctl network set --nat on` i reguły zapory z kroków 6 i 9.

**SERWER, administrator**

```bash
sudo vpnctl network set --nat off --yes
sudo ufw route delete allow in on tun-vpnctl
sudo systemctl disable --now openvpn-server@vpnctl vpnctl-authd.socket vpnctl-authd.service vpnctl-monitor.timer vpnctl-export-clean.timer
sudo ufw delete allow 1194/udp
```

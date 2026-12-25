# Po instalacji

VPN już działa? Tu są rzeczy, które robisz raz albo rzadko. Pierwsza instalacja jest w [Starcie](START.md), a zmiany u ludzi w [przykładach](PRZYKLADY.md).

- [SSH tylko z kluczem](#ssh-tylko-z-kluczem)
- [Sieć i DNS dla wszystkich](#sieć-i-dns-dla-wszystkich)
- [Ostrzeżenia i terminy](#ostrzeżenia-i-terminy)
- [Kopia zapasowa](#kopia-zapasowa)
- [Odtworzenie](#odtworzenie)
- [Aktualizacja](#aktualizacja)
- [Zmiana miejsca CA](#zmiana-miejsca-ca)
- [Wyłączenie VPN](#wyłączenie-vpn)
- [Uprawnienia, dla dociekliwych](#uprawnienia-dla-dociekliwych)

Pracujesz na swoim koncie z `sudo`, tak jak w Starcie. `jan` i `vpn.firma.pl` zamień na swoje.

## SSH tylko z kluczem

Hasło do serwera można zgadnąć, klucza nie.

💻 **Twój komputer**. Masz już klucz SSH? Pomiń pierwszy wiersz.

```bash
ssh-keygen -t ed25519
ssh-copy-id jan@vpn.firma.pl
```

Sprawdź, czy klucz działa:

```bash
ssh -o PreferredAuthentications=publickey \
  jan@vpn.firma.pl echo klucz działa
```

✅ Widać `klucz działa`. Jeśli nie, nie idź dalej.

**Masz CA na osobnym komputerze?** Najpierw zrób na nim to samo, inaczej nie połączy się z serwerem.

### Klucz dla osobnej maszyny CA

🔐 **Maszyna CA**:

```bash
ssh-keygen -t ed25519
ssh-copy-id jan@vpn.firma.pl
```

```bash
ssh -o PreferredAuthentications=publickey \
  jan@vpn.firma.pl echo klucz działa
```

✅ Widać `klucz działa`.

Hasła są już wyłączone i `ssh-copy-id` nie działa? Dopisz treść pliku `~/.ssh/id_ed25519.pub` z maszyny CA do pliku `~/.ssh/authorized_keys` na serwerze.

### Wyłącz hasła

🖥️ **Serwer**. Nie zamykaj tego okna do końca kroku.

```bash
sudo tee /etc/ssh/sshd_config.d/00-tylko-klucz.conf <<'KONIEC'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
KONIEC
sudo sshd -t && sudo systemctl reload ssh
```

Zaloguj się w **nowym** oknie. Udało się? Możesz zamknąć stare.

Nie udało się? Cofnij zmianę w starym oknie: usuń plik `00-tylko-klucz.conf` i wykonaj `sudo systemctl reload ssh`.

## Sieć i DNS dla wszystkich

Każdy może mieć [własne sieci i DNS](PRZYKLADY.md#kto-co-widzi). Tu ustawiasz wartości domyślne, czyli dla tych, którzy własnych nie mają.

🖥️ **Serwer**:

```bash
sudo vpnctl network set \
  --routes 10.20.0.0/16 \
  --dns 10.20.0.53 --domain firma.lan
```

✅ Widać `DNS: 10.20.0.53`. Ludzie rozłączą się i sami połączą ponownie, z tym samym profilem.

Bez wspólnego DNS:

```bash
sudo vpnctl network set --dns none --domain none
```

### Co wolno osobie w VPN

- Jej sieci firmowe: tak.
- Jej serwer DNS: tak, ale tylko pytania o nazwy.
- Internet przez serwer: tylko z `--traffic full`.
- Cała reszta firmy i inni ludzie w VPN: nie.

Pilnuje tego serwer. Zmiany na laptopie nic nie dadzą.

Przekazywanie pakietów i maskaradę włącza sam vpnctl. [Jak to sprawdzić i co jeszcze jest ustawione](USTAWIENIA-SERWERA.md).

### Konflikt z siecią domową

Firma i dom pracownika mają tę samą sieć, np. `192.168.1.0/24`? Wtedy pracownik nie dotrze do części firmy. Pomaga tylko zmiana adresów w firmie, np. na `10.83.0.0/16`.

### Ograniczenia po stronie klienta

- **Po rozłączeniu VPN** ruch idzie zwykłą drogą. Serwer nie może tego zablokować.
- **Drukarka w domu** działa także wtedy, gdy cały internet idzie przez VPN.
- **DNS na Linuksie:** OpenVPN 2.7 ustawia go sam. Dla 2.6 użyj NetworkManagera albo pakietu `openvpn-systemd-resolved`.
- **Błąd `can't add IPv6` na Linuksie:** dopisz w profilu `pull-filter ignore "ifconfig-ipv6"`.
- **Windows, Mac i telefony:** jeszcze nie sprawdziliśmy. W pilotażu zobacz na stronie typu „jaki mam adres IP”, czy ruch idzie przez firmę.

## Ostrzeżenia i terminy

Serwer sam sprawdza się co 15 minut. O problemie mówi przy każdym poleceniu `vpnctl`, ale **nie wysyła wiadomości**. Zaglądaj raz w tygodniu:

🖥️ **Serwer**:

```bash
sudo vpnctl monitor
```

✅ Widać `Bez ostrzeżeń`.

- **CRL:** 180 dni. Odświeżaj co 3 miesiące: [jeden serwer](START-JEDEN-SERWER.md#pamiętaj-co-3-miesiące), [osobna CA](START-OSOBNA-CA.md#pamiętaj-co-3-miesiące).
- **Profile ludzi:** rok. Ostrzeżenie 7 dni wcześniej. [Wydaj nowy](PRZYKLADY.md#nowy-profil-przed-końcem-ważności).
- **Certyfikat serwera:** 825 dni. Ostrzeżenie 30 dni wcześniej.
- **CA:** 10 lat. Ostrzeżenie 180 dni wcześniej.

### Własny alarm

Serwer może przy każdym problemie uruchomić Twój program. Ten przykład tylko zapisuje wiersz w dzienniku. Zamiast `logger` wstaw wysłanie wiadomości.

🖥️ **Serwer**:

```bash
sudo mkdir -p /etc/systemd/system/vpnctl-monitor.service.d
sudo tee /etc/systemd/system/vpnctl-monitor.service.d/alarm.conf <<'KONIEC'
[Unit]
OnFailure=vpnctl-alarm.service
KONIEC
sudo tee /etc/systemd/system/vpnctl-alarm.service <<'KONIEC'
[Service]
Type=oneshot
ExecStart=/usr/bin/logger -p daemon.err "vpnctl: problem"
KONIEC
sudo systemctl daemon-reload
```

Masz system monitoringu? Niech czyta `/run/vpnctl-monitor/status.json`: pole `ok` i wiek `generated_at`. Jego konto dodaj do grupy `vpnctl-monitor`.

### Nowy certyfikat serwera: jeden serwer

Restart rozłącza wszystkich na chwilę.

🖥️ **Serwer**:

```bash
sudo vpnctl ca renew-server
sudo systemctl restart openvpn-server@vpnctl
```

### Nowy certyfikat serwera: osobna CA

🖥️ **Serwer**:

```bash
sudo vpnctl ca renew-server
```

Zatwierdź go: kroki [6 i 7 ze Startu](START-OSOBNA-CA.md#6-zatwierdź-serwer), z `--allow-server`. Potem:

🖥️ **Serwer**:

```bash
sudo systemctl restart openvpn-server@vpnctl
```

## Kopia zapasowa

Rób ją po zmianach u ludzi. Kopia zawiera hasła i kody w postaci, którą trzeba chronić, dlatego jest zaszyfrowana. Wymyśl do niej osobne hasło.

### Kopia serwera

Przy CA na serwerze ta kopia obejmuje też CA.

🖥️ **Serwer**:

```bash
sudo -v
sudo flock /run/vpnctl/lock tar -C / -czf - \
  etc/vpnctl etc/openvpn/server/vpnctl.conf \
  etc/openvpn/ccd etc/openvpn/certificates \
  etc/openvpn/private etc/openvpn/vpnctl-policy \
  var/lib/vpnctl var/lib/vpn-auth |
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 \
  -salt -out ~/vpnctl-kopia.enc
```

Zabierz ją z serwera.

💻 **Twój komputer**:

```bash
scp jan@vpn.firma.pl:vpnctl-kopia.enc .
```

Sprawdź, czy da się otworzyć:

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
  -in vpnctl-kopia.enc | tar -tzf - | grep vpnctl.db
```

✅ Widać `var/lib/vpnctl/vpnctl.db`.

### Kopia osobnej CA

🔐 **Maszyna CA**:

```bash
tar -czf - vpnctl-ca |
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 \
  -salt -out vpnctl-ca-kopia.enc
```

Przenieś plik na nośnik, który trzymasz gdzie indziej.

## Odtworzenie

⚠️ Stara kopia **przywraca też dostęp**, który odebrano po jej zrobieniu. Od razu zablokuj te osoby jeszcze raz.

Na nowym serwerze najpierw zainstaluj vpnctl, jak w Starcie. Odtworzenia na innym serwerze jeszcze nie sprawdziliśmy.

### Odłóż obecne dane

VPN przestaje działać. Dane trafiają do `/root/vpnctl-odlozone`.

🖥️ **Serwer**:

```bash
sudo systemctl stop openvpn-server@vpnctl \
  vpnctl-authd.socket vpnctl-authd.service \
  vpnctl-monitor.timer vpnctl-export-clean.timer
sudo mkdir -m 700 /root/vpnctl-odlozone
sudo mkdir /root/vpnctl-odlozone/openvpn
sudo mv /etc/vpnctl /root/vpnctl-odlozone/ustawienia
sudo mv /etc/openvpn/ccd /etc/openvpn/certificates \
  /etc/openvpn/private /etc/openvpn/vpnctl-policy \
  /root/vpnctl-odlozone/openvpn/
sudo mv /var/lib/vpnctl /var/lib/vpn-auth \
  /root/vpnctl-odlozone/
```

### Rozpakuj kopię

🖥️ **Serwer**, z plikiem `vpnctl-kopia.enc` w Twoim katalogu:

```bash
sudo -v
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
  -in ~/vpnctl-kopia.enc | sudo tar -C / -xpzf -
sudo systemctl start vpnctl-authd.socket \
  vpnctl-monitor.timer vpnctl-export-clean.timer \
  openvpn-server@vpnctl
sudo vpnctl audit
```

✅ Widać `Rejestr, pliki, CA i CRL są zgodne`.

Na koniec odśwież CRL. Wszystko działa? Usuń `/root/vpnctl-odlozone`.

## Aktualizacja

Ludzie, blokady i ustawienia zostają, trwające połączenia też. Osoby z hasłem mogą w ciągu godziny zostać poproszone o nie jeszcze raz.

Zacznij od [kopii zapasowej](#kopia-zapasowa). W poleceniach zamiast `NOWA` wpisz numer nowej wersji.

💻 **Twój komputer**, w katalogu projektu:

```bash
git pull
make release
```

```bash
cd dist
scp vpnctl-NOWA.tar.gz vpnctl-NOWA.tar.gz.sig \
  jan@vpn.firma.pl:
```

🖥️ **Serwer**. Paczki nie rozpakowuj, program sam sprawdzi jej podpis:

```bash
sudo /opt/vpnctl/current/install.py \
  upgrade vpnctl-NOWA.tar.gz
sudo vpnctl audit
```

Gdy nowa wersja nie wstanie, program sam wróci do poprzedniej.

Nie pamiętasz hasła, o które pyta `make release`? [Zrób nowy klucz](PROBLEMY.md#zgubione-hasło-do-podpisywania-paczek).

### Powrót do poprzedniej wersji

🖥️ **Serwer**:

```bash
sudo /opt/vpnctl/current/install.py rollback
sudo vpnctl audit
```

Zmienia się tylko program. Kto stracił dostęp, nadal go nie ma. Jeśli powrót nie jest możliwy, program odmówi i niczego nie zmieni.

### Program na osobnej maszynie CA

Pobierz nową paczkę i rozpakuj ją jak w [kroku 5 Startu](START-OSOBNA-CA.md#5-przygotuj-maszynę-ca), ale bez `init`. Katalogu `vpnctl-ca` nie ruszaj.

## Zmiana miejsca CA

Powstaje nowa CA, więc **każdy dostaje nowy profil i hasło**, a VPN ma przerwę. Starego klucza nie wolno przenosić.

1. Zapisz, kto ma jaki adres: `sudo vpnctl list`.
2. Zrób [kopię zapasową](#kopia-zapasowa).
3. [Odłóż obecne dane](#odłóż-obecne-dane).
4. Wykonaj drugą instrukcję **od kroku 4**: [CA na osobnym komputerze](START-OSOBNA-CA.md#4-zainstaluj-vpnctl) albo [wszystko na jednym serwerze](START-JEDEN-SERWER.md#4-zainstaluj-vpnctl).

Przechodzisz na osobną CA, a SSH działa tylko z kluczem? Najpierw dodaj [klucz maszyny CA](#klucz-dla-osobnej-maszyny-ca).

Przy dodawaniu ludzi podaj ich dawne adresy:

🖥️ **Serwer**:

```bash
sudo vpnctl add anna --device laptop \
  --auth cert-pass --ip 10.203.47.10 \
  --routes 10.20.0.0/16
```

Wszyscy działają? Usuń stary klucz, a potem także stare kopie:

```bash
sudo rm -r /root/vpnctl-odlozone
```

## Wyłączenie VPN

Rozłącza wszystkich od razu. Danych nie usuwa.

🖥️ **Serwer**:

```bash
sudo vpnctl network set --nat off
sudo systemctl disable --now openvpn-server@vpnctl \
  vpnctl-authd.socket vpnctl-authd.service \
  vpnctl-monitor.timer vpnctl-export-clean.timer
sudo ufw route delete allow in on tun-vpnctl
sudo ufw delete allow 1194/udp
```

### Ponowne włączenie

🖥️ **Serwer**:

```bash
sudo /opt/vpnctl/current/install.py install
sudo vpnctl network set --nat on
sudo ufw allow 1194/udp
sudo ufw route allow in on tun-vpnctl
```

## Uprawnienia, dla dociekliwych

Pełna lista plików, kont i usług: [Co i gdzie powstaje](PLIKI.md). Prawa do plików sprawdza za Ciebie `audit`:

🖥️ **Serwer**:

```bash
sudo vpnctl audit
```

✅ Widać `Rejestr, pliki, CA i CRL są zgodne`.

Chcesz zobaczyć najważniejsze sam?

```bash
sudo stat -c '%U:%G %a %n' \
  /etc/vpnctl /etc/vpnctl/vpnctl.conf \
  /etc/openvpn/private /etc/openvpn/private/server.key \
  /etc/openvpn/ccd /etc/openvpn/vpnctl-policy \
  /var/lib/vpnctl /var/lib/vpnctl/vpnctl.db \
  /var/lib/vpn-auth/passwords /var/lib/vpn-auth/totp \
  /run/vpnctl/export /run/vpnctl-monitor/status.json
```

```text
root:root 700 /etc/vpnctl
root:root 600 /etc/vpnctl/vpnctl.conf
root:root 700 /etc/openvpn/private
root:root 600 /etc/openvpn/private/server.key
root:vpn-svc 750 /etc/openvpn/ccd
root:vpn-auth 750 /etc/openvpn/vpnctl-policy
root:root 700 /var/lib/vpnctl
root:root 600 /var/lib/vpnctl/vpnctl.db
root:vpn-auth 750 /var/lib/vpn-auth/passwords
vpn-auth:vpn-auth 700 /var/lib/vpn-auth/totp
root:root 700 /run/vpnctl/export
root:vpnctl-monitor 640 /run/vpnctl-monitor/status.json
```

### Klucz CA: jeden serwer

🖥️ **Serwer**:

```bash
sudo stat -c '%U:%G %a %n' /var/lib/vpnctl/ca/ca.key
```

```text
root:root 600 /var/lib/vpnctl/ca/ca.key
```

### Klucz CA: osobna CA

🔐 **Maszyna CA**:

```bash
stat -c '%U:%G %a %n' vpnctl-ca vpnctl-ca/ca.key
```

```text
jan:jan 700 vpnctl-ca
jan:jan 600 vpnctl-ca/ca.key
```

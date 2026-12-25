# Przykłady

Od potrzeby do wyniku. Znajdź swoją sytuację, skopiuj polecenie, porównaj efekt. Wszystkie opcje opisują [polecenia](POLECENIA.md), a pierwszą instalację [wdrożenie](WDROZENIE.md).

| Logowanie | Sieć | Zmiany | Utrzymanie |
|---|---|---|---|
| [Osoba na miejscu](#osoba-na-miejscu-hasło-i-kod-totp) | [Wspólna sieć firmowa i DNS](#wspólna-sieć-firmowa-i-dns) | [Kto jest połączony](#kto-jest-połączony) | [Nowa CRL](#nowa-crl) |
| [Osoba zdalna](#osoba-zdalna-kod-qr-w-pliku) | [Cały ruch przez VPN](#jeden-klient-cały-ruch-przez-vpn) | [Zgubiony laptop](#zgubiony-laptop) | [Kopia i odtworzenie](#kopia-i-odtworzenie) |
| [Tylko hasło](#tylko-hasło) | [Tylko własne sieci](#inny-klient-tylko-jego-sieci) | [Nowy telefon z TOTP](#nowy-telefon-z-totp) | [Aktualizacja i wycofanie](#aktualizacja-i-wycofanie) |
| [Tylko kod TOTP](#tylko-kod-totp) | [Własny DNS](#własny-dns-jednego-urządzenia) | [Zapomniane hasło](#zapomniane-hasło) | [Monitoring](#monitoring) |
| [Sonda bez hasła](#sonda-bez-hasła) | [Tylko jeden serwer](#dostęp-tylko-do-jednego-serwera) | [Zmiana metody](#zmiana-metody-logowania) | [JSON w skryptach](#json-w-skryptach) |
| [Kilka urządzeń](#kilka-urządzeń-jednej-osoby) | [Sieć od razu przy dodawaniu](#sieć-od-razu-przy-dodawaniu) | [Wymiana kluczy](#wymiana-kluczy-przed-końcem-ważności) | |
| [Stałe IP](#wybrany-stały-adres-ip) | [Powrót do domyślnych](#powrót-do-ustawień-domyślnych) | [Odejście pracownika](#odejście-pracownika) | |
| | | [Czas logowania](#jak-często-pytać-o-hasło-i-kod) | |

## Jak czytać przykłady

- Wszystkie polecenia wykonujesz na **SERWERZE, z konta administratora** przez `sudo`. Inne miejsce jest zawsze podane.
- Przykłady tworzą jedną historię i pokazują wariant z **CA na serwerze**. Program pyta wtedy o hasło CA.
- Przy **osobnej CA** program nie pyta o jej hasło, a zamiast ścieżki profilu pokazuje `Profil powstanie po podpisie CA`. Wykonaj wtedy [podpis](WDROZENIE.md#podpis). Jeden podpis obejmuje wszystkie oczekujące zmiany.
- Nowe profile są w `/run/vpnctl/export` i znikają po 30 minutach. Jak je przekazać, opisuje [wdrożenie](WDROZENIE.md#przekazanie-profilu). Użytkownikowi wyślij też [jego instrukcję](UZYTKOWNIK.md).
- Wyniki są skrócone. Daty u Ciebie będą inne.

Każde polecenie z tej strony wykonuje w laboratorium `make lab-examples` i porównuje wynik z podanym.

## Logowanie

### Osoba na miejscu: hasło i kod TOTP

Anna siedzi obok i ma telefon z aplikacją uwierzytelniającą. Sama wpisuje hasło i skanuje kod QR z ekranu.

```bash
sudo vpnctl add anna --device laptop --auth cert-pass-totp --description "Anna, księgowość"
```

```text
Gotowe: anna-laptop
Adres VPN: 10.203.47.10
Logowanie: certyfikat + hasło + kod TOTP
Certyfikat ważny do: 2027-12-25
Profil: /run/vpnctl/export/anna-laptop.ovpn (zostanie usunięty po 30 min)
```

**Efekt:** Anna łączy się loginem `anna`, hasłem i kodem. Przez 8 godzin nie jest pytana ponownie.

### Osoba zdalna: kod QR w pliku

Piotr jest w innym mieście. Hasło uzgadniasz z nim przez telefon i wpisujesz sam, a kod QR trafia do pliku.

```bash
sudo vpnctl add piotr --device laptop --auth cert-pass-totp --totp-file png
```

```text
Gotowe: piotr-laptop
Adres VPN: 10.203.47.11
```

Plik z kodem to `/run/vpnctl/export/piotr-totp.png`. Wyślij go inną drogą niż profil. Do potwierdzenia Piotr nie może się zalogować. Gdy zeskanuje kod, poproś go o aktualne 6 cyfr i podaj je w ciągu 2 minut:

```bash
sudo vpnctl mfa confirm piotr
```

```text
Użytkownik: piotr
TOTP zarejestrowany: tak
```

**Efekt:** plik z kodem znika z serwera, a Piotr może się zalogować.

### Tylko hasło

```bash
sudo vpnctl add marta --device laptop --auth cert-pass
```

```text
Gotowe: marta-laptop
Logowanie: certyfikat + hasło
```

**Efekt:** Marta podaje login i hasło. Kto zdobędzie profil i hasło, zaloguje się za nią, dlatego dla pracowników lepsza jest metoda z kodem.

### Tylko kod TOTP

```bash
sudo vpnctl add jan --device laptop --auth cert-totp
```

```text
Gotowe: jan-laptop
Logowanie: certyfikat + kod TOTP
```

**Efekt:** Jan podaje login, a w polu hasła wpisuje 6 cyfr z aplikacji.

### Sonda bez hasła

Czujnik w magazynie łączy się sam, nikt nie wpisze hasła.

```bash
sudo vpnctl add sonda --device magazyn --auth cert --days 730
```

```text
Gotowe: sonda-magazyn
Logowanie: tylko certyfikat
Sam plik daje pełny dostęp, bo ta metoda nie wymaga hasła.
```

**Efekt:** wystarczy sam plik. Ogranicz takie urządzenie do [jednego serwera](#dostęp-tylko-do-jednego-serwera).

### Kilka urządzeń jednej osoby

Anna chce też łączyć się z telefonu.

```bash
sudo vpnctl add anna --device telefon --auth cert-totp
sudo vpnctl show anna
```

```text
Gotowe: anna-telefon
Użytkownik: anna (aktywny)
Opis: Anna, księgowość
Hasło ustawione: tak
TOTP zarejestrowany: tak
anna-laptop   cert-pass-totp  10.203.47.10  aktywne  2027-12-25  żadna sieć (domyślne)
anna-telefon  cert-totp       10.203.47.15  aktywne  2027-12-25  żadna sieć (domyślne)
```

**Efekt:** każde urządzenie ma własny profil, adres i metodę, a hasło i TOTP są wspólne. Program nie pyta o nie drugi raz. Nie kopiuj jednego profilu na dwa urządzenia: będą się nawzajem rozłączać.

### Wybrany stały adres IP

Każde urządzenie zawsze ma stały adres. Możesz go wybrać, na przykład dla drukarki albo reguł w innej zaporze.

```bash
sudo vpnctl ip free
sudo vpnctl add drukarnia --device pc --auth cert --ip 10.203.47.50
```

```text
Wolne adresy: 235. Najbliższe: 10.203.47.16
Gotowe: drukarnia-pc
Adres VPN: 10.203.47.50
```

**Efekt:** adres zostaje ten sam po wymianie klucza, blokadzie i restarcie.

## Sieć

Klient dostaje ustawienia sieci z serwera przy łączeniu, więc profile zostają te same. Zmiana rozłącza najwyżej urządzenia, których dotyczy, i same łączą się ponownie. Wyjątek: zmiana wspólnych sieci firmowych rozłącza wszystkich.

### Wspólna sieć firmowa i DNS

Wszyscy mają widzieć sieć firmową i używać firmowego DNS. Internet pracownika idzie jego łączem.

```bash
sudo vpnctl network set --routes 10.20.0.0/16 --dns 10.20.0.53 --domain firma.lan
```

```text
Ruch klientów: tylko sieci firmowe (split)
DNS: 10.20.0.53
Domena: firma.lan
Sieci firmowe: 10.20.0.0/16
Przekazywanie i NAT w vpnctl: włączone
```

**Efekt:** `10.20.x.x` i nazwy `*.firma.lan` działają przez VPN. Z ufw potrzebne jest jeszcze jedno polecenie z [kroku 9 wdrożenia](WDROZENIE.md#9-sieć-firmowa-dns-i-cały-ruch-przez-vpn).

### Jeden klient: cały ruch przez VPN

Anna pracuje z hoteli. Cały jej internet ma iść przez firmę.

```bash
sudo vpnctl network device anna-laptop full
```

```text
Urządzenie: anna-laptop (10.203.47.10)
Ruch: cały przez VPN (full) (własne)
Sieci: 10.20.0.0/16 (domyślne)
DNS: 10.20.0.53 (domyślne)
```

**Efekt:** strona typu „jaki mam adres IP” pokazuje Annie adres firmy. IPv6 jest zatrzymany. Pozostali nadal korzystają z internetu bezpośrednio.

### Inny klient: tylko jego sieci

Piotr obsługuje jeden dział i ma widzieć tylko jego sieć. Internet zostaje poza VPN.

```bash
sudo vpnctl network device piotr-laptop split --routes 10.20.5.0/24
sudo vpnctl list
```

```text
Urządzenie: piotr-laptop (10.203.47.11)
Ruch: tylko sieci z listy (split) (własne)
Sieci: 10.20.5.0/24 (własne)
anna-laptop    cert-pass-totp  10.203.47.10  aktywne  2027-12-25  cały ruch (własne)
piotr-laptop   cert-pass-totp  10.203.47.11  aktywne  2027-12-25  10.20.5.0/24 (własne)
```

**Efekt:** Piotr dociera tylko do `10.20.5.x`. Ręczne dodanie trasy na laptopie nic nie da, bo resztę odrzuca serwer.

### Własny DNS jednego urządzenia

Dział Piotra ma osobny serwer DNS.

```bash
sudo vpnctl network device piotr-laptop --dns 10.20.5.53 --domain dzial.firma.lan
```

```text
Sieci: 10.20.5.0/24 (własne)
DNS: 10.20.5.53 (własne)
Domena: dzial.firma.lan (własne)
```

**Efekt:** zmienia się tylko to, co podano. Serwer DNS spoza sieci urządzenia też zadziała, ale tylko na porcie 53. `--dns none` oznacza, że urządzenie zostaje przy swoim zwykłym DNS.

### Dostęp tylko do jednego serwera

Sonda ma wysyłać dane na jeden serwer i nic więcej.

```bash
sudo vpnctl network device sonda-magazyn split --routes 10.20.0.10/32 --dns none --domain none
```

```text
Sieci: 10.20.0.10/32 (własne)
DNS: bez zmian u klienta (własne)
```

**Efekt:** nawet ze skradzionym profilem sondy nie da się dotrzeć do reszty firmy.

### Sieć od razu przy dodawaniu

```bash
sudo vpnctl add ewa --device laptop --auth cert-pass --traffic full --dns 10.20.0.53
sudo vpnctl add tomek --device laptop --auth cert-pass --routes 10.20.5.0/24 10.20.7.0/24
```

```text
Gotowe: ewa-laptop
Gotowe: tomek-laptop
```

**Efekt:** ustawienia działają od pierwszego połączenia. Menu pyta o to samo w „Dodaj urządzenie”.

### Najpierw sprawdź skutki

`--dry-run` pokazuje, co się stanie, i niczego nie zmienia.

```bash
sudo vpnctl network set --traffic full --dry-run
```

```text
Próba, nic nie zmieniono:
  traffic: full
  dns: 10.20.0.53
    - Własne ustawienia zachowają: anna-laptop, ewa-laptop, piotr-laptop
```

### Powrót do ustawień domyślnych

```bash
sudo vpnctl network device piotr-laptop --dns default --domain default
sudo vpnctl network device tomek-laptop default
```

```text
DNS: 10.20.0.53 (domyślne)
Urządzenie: tomek-laptop (10.203.47.17)
Sieci: 10.20.0.0/16 (domyślne)
```

**Efekt:** Piotr odzyskał wspólny DNS, ale zachował swoją sieć. Tomek ma wszystko jak reszta.

## Zmiany

### Kto jest połączony

```bash
sudo vpnctl sessions
sudo vpnctl disconnect marta-laptop
```

```text
Urządzenie: marta-laptop
```

**Efekt:** `sessions` pokazuje urządzenie, adres VPN, adres, z którego się łączy, i czas. `disconnect` tylko przerywa sesję, klient może wrócić. Żeby nie wrócił, użyj `device disable`.

### Zgubiony laptop

Anna zgubiła laptop i ma już nowy.

```bash
sudo vpnctl rekey anna-laptop --lost
```

```text
Gotowe: anna-laptop
Adres VPN: 10.203.47.10
```

**Efekt:** stary profil przestaje działać od razu i na zawsze. Nowy profil ma ten sam adres i te same ustawienia sieci. Zmień też hasło (`passwd`), jeśli mogło być zapisane na laptopie.

Nie wiadomo jeszcze, czy laptop się znajdzie? Zablokuj go, a potem odblokuj albo usuń:

```bash
sudo vpnctl device disable anna-telefon
sudo vpnctl device enable anna-telefon
```

```text
Stan: zablokowane
Stan: aktywne
```

### Nowy telefon z TOTP

Osoba na miejscu skanuje nowy kod z ekranu:

```bash
sudo vpnctl mfa reset anna
```

```text
Użytkownik: anna
TOTP zarejestrowany: tak
```

Osoba zdalna dostaje plik, jak przy dodawaniu:

```bash
sudo vpnctl mfa reset piotr --file png
sudo vpnctl mfa confirm piotr
```

```text
Zapisano TOTP dla piotr: /run/vpnctl/export/piotr-totp.png (plik zniknie po 30 min)
TOTP zarejestrowany: tak
```

**Efekt:** kody ze starego telefonu przestają działać od razu. Profil się nie zmienia.

### Zapomniane hasło

```bash
sudo vpnctl passwd marta
```

```text
Użytkownik: marta
```

**Efekt:** stare hasło nie działa, a trwające sesje z hasłem kończą się. Hasła nie da się odczytać, można tylko ustawić nowe.

### Zmiana metody logowania

Marta ma od teraz podawać też kod.

```bash
sudo vpnctl auth set marta-laptop cert-pass-totp
```

```text
Gotowe: marta-laptop
Logowanie: certyfikat + hasło + kod TOTP
```

**Efekt:** potrzebny jest nowy profil, stary przestaje działać. Hasło zostaje, a program prosi o rejestrację brakującego TOTP.

### Wymiana kluczy przed końcem ważności

Certyfikaty są ważne rok. Sprawdź, co wygasa w ciągu 400 dni, i wydaj nowy profil z tym samym adresem:

```bash
sudo vpnctl expiry --days 400
sudo vpnctl rekey jan-laptop
```

```text
Wygasa w ciągu 400 dni
Gotowe: jan-laptop
```

Gdy przekazanie całego profilu jest kłopotliwe, przedłuż sam certyfikat:

```bash
sudo vpnctl renew sonda-magazyn --days 730
```

```text
Nowy certyfikat: /run/vpnctl/export/sonda-magazyn.crt (zostanie usunięty po 30 min)
```

**Efekt:** w profilu wystarczy podmienić treść między `<cert>` i `</cert>`. Stary certyfikat przestaje działać, więc zrób to od razu.

### Odejście pracownika

```bash
sudo vpnctl user remove tomek
sudo vpnctl ip list
```

```text
Użytkownik: tomek
Stan: usunięte
Usunięte urządzenia: tomek-laptop
Unieważnienie certyfikatu: wykonane
10.203.47.17  wycofany      tomek-laptop
```

**Efekt:** dostęp znika od razu, także bez podpisu CA. Adres jest wycofany, żeby nikt nie odziedziczył po nim uprawnień w innych zaporach. Gdy je sprawdzisz, zwolnij go:

```bash
sudo vpnctl ip release 10.203.47.17
```

```text
Adres: 10.203.47.17
Poprzednie urządzenie: tomek-laptop
```

Na czas urlopu albo sporu użyj blokady konta: `sudo vpnctl user disable marta`, a potem `sudo vpnctl user enable marta`.

### Jak często pytać o hasło i kod

Domyślnie co 8 godzin od zalogowania. Zmiana działa od razu, także dla połączonych.

```bash
sudo vpnctl settings token-lifetime 12h
```

```text
Token sesji jest ważny 12h (wcześniej 8h). Działa od razu, bez restartu OpenVPN.
```

**Efekt:** klient sam wraca po uśpieniu laptopa i nie pyta o hasło do 12 godzin. Koniec ważności sprawdza się przy odnowieniu kluczy, więc sesja może potrwać do godziny dłużej. Nie dotyczy metody `cert`.

## Utrzymanie

### Nowa CRL

Co najmniej raz na 3 miesiące, nawet bez zmian. Po 180 dniach bez podpisu serwer odrzuci wszystkich.

```bash
sudo vpnctl ca sign
sudo vpnctl ca status
```

```text
CRL numer
CA: na tym serwerze, klucz zaszyfrowany hasłem
Czeka na podpis: nic
Czeka na unieważnienie: nic
```

Przy osobnej CA zrób zwykły [podpis](WDROZENIE.md#podpis): `ca export`, `vpnctl-ca sign`, `ca import`.

### Kopia i odtworzenie

Kopię robisz poleceniami z [kroku 12 wdrożenia](WDROZENIE.md#12-kopia-zapasowa), tam też jest odtworzenie. Sprawdź, czy kopię da się otworzyć i czy jest w niej baza:

```bash
sudo flock /run/vpnctl/lock tar -C / -czf - etc/vpnctl etc/openvpn/server/vpnctl.conf etc/openvpn/ccd etc/openvpn/certificates etc/openvpn/private etc/openvpn/vpnctl-policy var/lib/vpnctl var/lib/vpn-auth | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -out ~/vpnctl-kopia.enc
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in ~/vpnctl-kopia.enc | tar -tzf - | grep vpnctl.db
```

```text
var/lib/vpnctl/vpnctl.db
```

### Aktualizacja i wycofanie

Pełna procedura jest w [kroku 13 wdrożenia](WDROZENIE.md#13-aktualizacja-i-wycofanie). W skrócie: podpisana paczka i plik `.sig` na serwer, potem `install.py upgrade`. Powrót to `install.py rollback`.

**Efekt:** użytkownicy, blokady i trwające połączenia zostają. Zła paczka albo zły podpis niczego nie zmieniają.

### Monitoring

```bash
sudo vpnctl monitor
sudo cat /run/vpnctl-monitor/status.json
```

```text
Bez ostrzeżeń. CRL: 179 dni, serwer: 824 dni, CA: 3649 dni.
"ok": true
```

Serwer robi to sam co 15 minut. Twój system monitoringu powinien czytać `status.json` i sprawdzać `ok` oraz wiek `generated_at`.

Bez monitoringu możesz uruchamiać własny program przy każdym problemie. Tu tylko zapisuje wiersz do dziennika, wstaw w to miejsce wysłanie wiadomości:

```bash
sudo mkdir -p /etc/systemd/system/vpnctl-monitor.service.d
printf '[Unit]\nOnFailure=vpnctl-alarm.service\n' | sudo tee /etc/systemd/system/vpnctl-monitor.service.d/alarm.conf
printf '[Service]\nType=oneshot\nExecStart=/usr/bin/logger -p daemon.err "vpnctl zgłasza problem"\n' | sudo tee /etc/systemd/system/vpnctl-alarm.service
sudo systemctl daemon-reload
```

```text
OnFailure=vpnctl-alarm.service
```

**Efekt:** gdy kontrola coś znajdzie, w dzienniku pojawi się „vpnctl zgłasza problem”.

### JSON w skryptach

Lista urządzeń, które mają cały ruch przez VPN:

```bash
sudo vpnctl list --json > urzadzenia.json
python3 - <<'KONIEC'
import json
for d in json.load(open("urzadzenia.json"))["data"]:
    if d["network"]["traffic"] == "full":
        print(d["cn"], d["ip"])
KONIEC
```

```text
anna-laptop 10.203.47.10
ewa-laptop 10.203.47.16
```

Kilka osób naraz, bez pytań na terminalu. Hasło CA czeka w pliku roota tylko na czas pracy skryptu, a hasła VPN powstają losowo:

```bash
umask 077
sudo sh -c 'umask 077; systemd-ask-password "Hasło CA:" > /root/ca-na-chwile'
for login in adam beata; do
  openssl rand -base64 15 > "$login.haslo"
  sudo vpnctl add "$login" --device laptop --auth cert-pass --password-stdin --ca-pass-file /root/ca-na-chwile --json < "$login.haslo" || break
done
sudo rm /root/ca-na-chwile
```

```text
"ok": true, "data": {"cn": "adam-laptop"
"ok": true, "data": {"cn": "beata-laptop"
```

Przekaż hasła i usuń pliki `*.haslo`. W skrypcie sprawdzaj [kod wyjścia](POLECENIA.md#json-i-kody-wyjścia): 0 oznacza sukces, a 6 stan do dokończenia.

### Ostatnia kontrola

Po większych zmianach:

```bash
sudo vpnctl audit
sudo vpnctl doctor
```

```text
Rejestr, pliki, CA i CRL są zgodne.
OK    brama VPN: przekazywanie i NAT
OK    openvpn-server@vpnctl.service
```

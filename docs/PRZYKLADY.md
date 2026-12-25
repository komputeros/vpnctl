# Przykłady

Znajdź swoją sytuację, skopiuj polecenie, sprawdź efekt. Wolisz klikać? Prawie to samo jest w menu: `sudo vpnctl menu`.

- **Logowanie:** [hasło i kod](#hasło-i-kod-z-telefonu), [osoba z daleka](#osoba-z-daleka), [dodaj kod](#dodaj-kod-komuś-kto-ma-samo-hasło), [sam kod](#sam-kod-bez-hasła), [czujnik](#urządzenie-bez-człowieka), [drugie urządzenie](#drugie-urządzenie-tej-samej-osoby), [stały adres](#wybrany-stały-adres)
- **Sieć:** [cały internet](#cały-internet-przez-vpn), [wybrane sieci](#tylko-wybrane-sieci), [własny DNS](#własny-dns), [cofnij](#cofnij-własne-ustawienia), [próba na sucho](#najpierw-sprawdź-skutki)
- **Zmiany:** [zgubiony laptop](#zgubiony-laptop), [nowy telefon](#nowy-telefon-z-kodami), [hasło](#zapomniane-hasło), [blokada](#blokada-na-jakiś-czas), [odejście](#odejście-pracownika), [nowy profil](#nowy-profil-przed-końcem-ważności), [częstość pytań](#rzadsze-pytanie-o-hasło)
- **Kontrola:** [kto jest połączony](#kto-jest-połączony), [czy wszystko działa](#czy-wszystko-działa), [skrypty](#json-w-skryptach)

Wszystko wpisujesz na 🖥️ **serwerze**, na swoim koncie z `sudo`.

**CA na serwerze?** Program czasem zapyta o hasło CA. To wszystko.

**CA na osobnym komputerze?** Po `add`, `rekey` i `auth set` zatwierdź zmianę [tak jak Annę](START-OSOBNA-CA.md#10-zatwierdź-annę). Dopiero wtedy powstaje profil. Kilka zmian możesz zatwierdzić naraz.

Nowy profil zawsze [pobierasz tak samo](START-JEDEN-SERWER.md#7-pobierz-plik-dla-anny), w ciągu 30 minut. Pracownikowi wyślij też [jego instrukcję](UZYTKOWNIK.md).

## Kto i jak się loguje

### Hasło i kod z telefonu

Najbezpieczniej dla pracowników. Piotr siedzi obok, sam wpisuje hasło i skanuje kod z ekranu.

```bash
sudo vpnctl add piotr --device laptop \
  --auth cert-pass-totp --routes 10.20.0.0/16
```

✅ Widać `Gotowe: piotr-laptop`. Piotr podaje login, hasło i 6 cyfr z telefonu.

### Osoba z daleka

Marta jest w innym mieście. Hasło uzgodnij przez telefon i wpisz sam. Kod QR trafi do pliku.

```bash
sudo vpnctl add marta --device laptop \
  --auth cert-pass-totp --routes 10.20.0.0/16 \
  --totp-file png
sudo install -m 600 -o "$USER" \
  /run/vpnctl/export/marta-totp.png .
```

Wyślij Marcie `marta-totp.png` inną drogą niż profil. Gdy go zeskanuje, niech poda Ci przez telefon aktualne 6 cyfr:

```bash
sudo vpnctl mfa confirm marta
rm marta-totp.png
```

✅ Widać `TOTP zarejestrowany: tak`. Dopiero teraz Marta może się zalogować.

### Dodaj kod komuś, kto ma samo hasło

Anna loguje się hasłem. Od dziś ma podawać też kod z telefonu.

```bash
sudo vpnctl auth set anna-laptop cert-pass-totp
```

✅ Widać `Gotowe: anna-laptop`. Stary profil przestaje działać, więc daj Annie nowy. Hasło zostaje.

### Sam kod, bez hasła

```bash
sudo vpnctl add ola --device laptop \
  --auth cert-totp --routes 10.20.0.0/16
```

✅ Widać `Gotowe: ola-laptop`. Ola wpisuje 6 cyfr tam, gdzie aplikacja pyta o hasło.

### Urządzenie bez człowieka

Czujnik w magazynie łączy się sam i widzi tylko jeden serwer.

```bash
sudo vpnctl add czujnik --device magazyn \
  --auth cert --routes 10.20.0.10/32
```

✅ Widać `Gotowe: czujnik-magazyn`. Tu wystarczy sam plik, bez hasła. Kto go zdobędzie, wejdzie, dlatego daj dostęp tylko do tego, co konieczne.

### Drugie urządzenie tej samej osoby

Każde urządzenie dostaje własny profil. Jeden profil na dwóch urządzeniach nie zadziała, będą się nawzajem rozłączać.

```bash
sudo vpnctl add anna --device telefon \
  --auth cert-pass --routes 10.20.0.0/16
```

✅ Widać `Gotowe: anna-telefon`. Hasło jest to samo co na laptopie.

### Wybrany stały adres

Każde urządzenie zawsze ma stały adres w VPN. Możesz go wybrać:

```bash
sudo vpnctl add drukarnia --device pc \
  --auth cert --ip 10.203.47.50
```

✅ Widać `Adres VPN: 10.203.47.50`.

Wolne adresy pokaże `sudo vpnctl ip free`.

## Kto co widzi

Zmiana działa od razu, profil zostaje ten sam. Osoba rozłączy się na chwilę i sama połączy.

### Cały internet przez VPN

Anna pracuje w hotelach. Cały jej internet ma iść przez firmę.

```bash
sudo vpnctl network device anna-laptop full
```

✅ Widać `Ruch: cały przez VPN`. Sieci firmowe Anna widzi jak dotąd.

### Tylko wybrane sieci

Piotr ma widzieć dwa działy i nic więcej. Internet idzie jego łączem.

```bash
sudo vpnctl network device piotr-laptop split \
  --routes 10.20.5.0/24 10.20.7.0/24
```

✅ Widać `Sieci: 10.20.5.0/24, 10.20.7.0/24`. Tyle sieci, ile chcesz, po spacji.

### Własny DNS

```bash
sudo vpnctl network device piotr-laptop \
  --dns 10.20.5.53 --domain dzial.firma.lan
```

✅ Widać `DNS: 10.20.5.53`. Sieci Piotra się nie zmieniły.

### Cofnij własne ustawienia

```bash
sudo vpnctl network device piotr-laptop default
```

✅ Piotr ma teraz to, co [ustawiono dla wszystkich](WDROZENIE.md#sieć-i-dns-dla-wszystkich). Jeśli nie ustawiono nic, nie widzi żadnej sieci firmowej.

### Najpierw sprawdź skutki

Dopisz `--dry-run`. Program powie, co by zrobił, i nic nie zmieni.

```bash
sudo vpnctl network device anna-laptop split --dry-run
```

✅ Widać `Próba, nic nie zmieniono`.

## Zmiany

### Zgubiony laptop

```bash
sudo vpnctl rekey anna-laptop --lost
```

✅ Stary profil przestaje działać **od razu**. Nowy ma ten sam adres i te same sieci. Hasło mogło być zapisane na laptopie? [Zmień je](#zapomniane-hasło).

### Nowy telefon z kodami

Osoba jest obok i skanuje kod z ekranu:

```bash
sudo vpnctl mfa reset piotr
```

✅ Stary telefon nie działa od razu, a profil zostaje ten sam.

Osoba jest daleko:

```bash
sudo vpnctl mfa reset marta --file png
```

Wyślij plik `marta-totp.png` i potwierdź kod jak [za pierwszym razem](#osoba-z-daleka).

### Zapomniane hasło

Nie da się go odczytać. Ustaw nowe:

```bash
sudo vpnctl passwd anna
```

✅ Stare hasło nie działa od razu.

### Blokada na jakiś czas

Urlop, spór albo laptop, który może się znajdzie:

```bash
sudo vpnctl user disable marta
```

Z powrotem:

```bash
sudo vpnctl user enable marta
```

✅ Marta łączy się tym samym profilem.

Jedno urządzenie zamiast całej osoby: `device disable marta-laptop`.

### Odejście pracownika

```bash
sudo vpnctl user remove ola
```

✅ Widać `Usunięte urządzenia: ola-laptop`. Dostęp znika od razu, także gdy maszyna CA jest wyłączona.

Jej adres zostaje zarezerwowany. Żeby mógł go dostać ktoś inny, zwolnij go. Numer jest w `sudo vpnctl ip list`:

```bash
sudo vpnctl ip release 10.203.47.13
```

### Nowy profil przed końcem ważności

Profil działa rok. Sprawdź, komu kończy się w ciągu 60 dni, i wydaj nowy:

```bash
sudo vpnctl expiry --days 60
sudo vpnctl rekey anna-telefon
```

✅ Widać `Gotowe: anna-telefon`. Adres, hasło i sieci zostają.

### Rzadsze pytanie o hasło

Po zalogowaniu program nie pyta o hasło i kod przez 8 godzin. Możesz to zmienić:

```bash
sudo vpnctl settings token-lifetime 12h
```

✅ Działa od razu, także dla połączonych.

## Kontrola

### Kto jest połączony

```bash
sudo vpnctl sessions
```

Rozłącz jedno urządzenie. Może wrócić, bo to nie blokada:

```bash
sudo vpnctl disconnect piotr-laptop
```

### Czy wszystko działa

```bash
sudo vpnctl doctor
sudo vpnctl audit
```

✅ Pierwsze polecenie sprawdza usługi, drugie pliki i zaporę. Widać `Rejestr, pliki, CA i CRL są zgodne`.

### JSON w skryptach

Każde polecenie z `--json` daje wynik dla programów. Kto ma cały internet przez VPN?

```bash
sudo vpnctl list --json | python3 -c '
import json, sys
for d in json.load(sys.stdin)["data"]:
    if d["network"]["traffic"] == "full":
        print(d["cn"], d["ip"])
'
```

✅ Widać `anna-laptop 10.203.47.10`.

Kilka osób naraz, bez pytań. Ten przykład jest dla CA na serwerze:

```bash
umask 077
sudo sh -c 'umask 077
systemd-ask-password "Hasło CA:" > /root/ca-na-chwile'
for login in adam beata; do
  openssl rand -base64 15 > "$login.haslo"
  sudo vpnctl add "$login" --device laptop \
    --auth cert-pass --password-stdin --json \
    --ca-pass-file /root/ca-na-chwile \
    < "$login.haslo" || break
done
sudo rm /root/ca-na-chwile
```

✅ Widać `adam-laptop` i `beata-laptop`.

Hasła są w plikach `adam.haslo` i `beata.haslo`. Przekaż je i usuń pliki. Kod wyjścia 0 oznacza sukces, [inne kody](POLECENIA.md#json-i-kody-wyjścia).

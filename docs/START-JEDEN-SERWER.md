# Wszystko na jednym serwerze

Od czystego systemu do pierwszej osoby połączonej z VPN. Serwer VPN i CA są na jednej maszynie. Wolisz inaczej? Wróć do [wyboru](START.md).

## Co przygotuj

- 🖥️ **Serwer**: czyste Ubuntu 24.04 albo Debian 13, z publicznym adresem.
- 💻 **Twój komputer**: Linux z pobranym projektem.

Wszędzie używasz swojego zwykłego konta z `sudo`. Nie zakładasz nowych kont, [dlaczego](START.md#1-z-jakiego-konta-pracować).

W poleceniach wstaw swoje dane:

- `jan`: Twoje konto na serwerze,
- `vpn.firma.pl`: adres serwera.

Po drodze wymyślisz trzy nowe hasła. Zapisz je w menedżerze haseł:

1. **Hasło do podpisywania paczek.** Chroni na Twoim komputerze klucz, którym podpisujesz paczki z programem. Podajesz je tylko przy `make release`. Nie jest to hasło do VPN ani hasło CA.
2. **Hasło CA** jest potrzebne przy dodawaniu ludzi. Co najmniej 14 znaków.
3. **Hasło Anny** do VPN. Co najmniej 12 znaków.

Program zapyta czasem też o zwykłe hasło Twojego konta. Wpisywanych haseł nie widać na ekranie, to normalne. Gdy widzisz `[t/N]`, wpisz `t`, bo sam Enter oznacza „nie”.

## 1. Zrób paczkę

💻 **Twój komputer**, w katalogu projektu:

```bash
make release-key
make release
```

Pierwsze polecenie wykonujesz tylko raz i pyta ono trzy razy o to samo, nowe hasło do podpisywania paczek. Drugie pyta o nie raz. Pytania są po angielsku: `password` albo `pass phrase`.

✅ Widać `Signature Verified Successfully`.

## 2. Wyślij ją na serwer

💻 **Twój komputer**:

```bash
cd dist
scp release.pub vpnctl-0.6.0.tar.gz jan@vpn.firma.pl:
```

## 3. Zainstaluj potrzebne programy

🖥️ **Serwer**. Zaloguj się przez `ssh jan@vpn.firma.pl` i wpisz:

```bash
sudo apt update
sudo apt install -y openvpn openssl python3 nftables ufw
sudo apt install -y libpam-google-authenticator qrencode
```

## 4. Zainstaluj vpnctl

🖥️ **Serwer**:

```bash
sudo tar -C /root --no-same-owner -xzf vpnctl-0.6.0.tar.gz
```

```bash
sudo python3 -I /root/vpnctl-0.6.0/install.py install \
  --remote vpn.firma.pl \
  --ca local \
  --release-key release.pub
```

Program poprosi o nowe **hasło CA**.

✅ Ostatnie wiersze zaczynają się od `OK`.

## 5. Otwórz zaporę

Najpierw SSH, żeby nie stracić dostępu do serwera.

🖥️ **Serwer**:

```bash
sudo ufw allow 22/tcp
sudo ufw allow 1194/udp
sudo ufw route allow in on tun-vpnctl
sudo ufw --force enable
```

Masz SSH na innym porcie? Zmień `22`. Serwer jest za routerem albo w chmurze? Otwórz tam też port UDP 1194.

✅ W **nowym** oknie nadal zalogujesz się przez SSH. Dopiero wtedy zamknij stare.

## 6. Dodaj Annę

🖥️ **Serwer**. Wybierz **jedno** z trzech poleceń. Zamiast `10.20.0.0/16` wstaw swoją sieć firmową. Kilka sieci podaj po spacji.

**Tylko sieć firmowa.** Internet Anny idzie jej własnym łączem:

```bash
sudo vpnctl add anna --device laptop \
  --auth cert-pass --routes 10.20.0.0/16
```

**Sieć firmowa i cały internet** przez VPN:

```bash
sudo vpnctl add anna --device laptop \
  --auth cert-pass --traffic full --routes 10.20.0.0/16
```

**Tylko internet** przez VPN, bez sieci firmowej:

```bash
sudo vpnctl add anna --device laptop \
  --auth cert-pass --traffic full
```

Program uprzedzi o przekazywaniu ruchu i NAT. Tak ma być, odpowiedz `t`. Potem wpisz hasło CA i dwa razy hasło Anny.

✅ Widać `Gotowe: anna-laptop`.

## 7. Pobierz plik dla Anny

Ten plik nazywa się **profil**. Znika z serwera po 30 minutach, więc nie odkładaj tego kroku.

🖥️ **Serwer**:

```bash
sudo install -m 600 -o "$USER" \
  /run/vpnctl/export/anna-laptop.ovpn .
```

💻 **Twój komputer**:

```bash
scp jan@vpn.firma.pl:anna-laptop.ovpn .
ssh jan@vpn.firma.pl rm anna-laptop.ovpn
```

Profil i hasło przekaż Annie **dwiema różnymi drogami**, np. plik komunikatorem, a hasło przez telefon.

## 8. Połącz się

👤 **Laptop Anny**, Linux:

```bash
sudo apt install -y openvpn
sudo openvpn --config anna-laptop.ovpn
```

Login to `anna`, nie `anna-laptop`. Hasło to hasło Anny. Okno musi zostać otwarte.

✅ `Initialization Sequence Completed` oznacza, że VPN działa. Ctrl+C rozłącza.

Windows, Mac i telefon: aplikacja OpenVPN Connect i ten sam plik. Tej aplikacji jeszcze nie sprawdziliśmy.

## Coś nie działa?

🖥️ **Serwer**:

```bash
sudo vpnctl doctor
```

Program wypisze, co jest nie tak. Więcej jest w [rozwiązywaniu problemów](PROBLEMY.md).

## Pamiętaj co 3 miesiące

Serwer ma listę unieważnionych przepustek, tak zwaną **CRL**. Trzeba ją odświeżać. Jeśli zapomnisz, po 180 dniach nikt się nie połączy. Program ostrzega miesiąc wcześniej.

🖥️ **Serwer**:

```bash
sudo vpnctl ca sign
```

## Zanim wpuścisz więcej osób

- [Wyłącz logowanie hasłem przez SSH](WDROZENIE.md#ssh-tylko-z-kluczem).
- [Dodaj ludziom kod z telefonu](PRZYKLADY.md#dodaj-kod-komuś-kto-ma-samo-hasło).
- Zrób [kopię zapasową](WDROZENIE.md#kopia-zapasowa).

Na co dzień wystarczy menu: `sudo vpnctl menu`.

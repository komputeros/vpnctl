# Ustawienia serwera

Co vpnctl ustawia na serwerze i dlaczego. Niczego z tej strony nie musisz wpisywać ręcznie.

- [Sprawdź to na serwerze](#sprawdź-to-na-serwerze)
- [Przekazywanie pakietów i maskarada](#przekazywanie-pakietów-i-maskarada)
- [Ustawienia OpenVPN](#ustawienia-openvpn)
- [Co możesz zmienić](#co-możesz-zmienić)

## Sprawdź to na serwerze

🖥️ **Serwer**:

```bash
sudo vpnctl doctor
```

✅ Przy sieci firmowej `10.20.0.0/16` widać między innymi:

```
OK     przekazywanie pakietów i NAT: przekazywanie włączone, maskarada załadowana, wróci po restarcie serwera
OK     trasy serwera do sieci klientów: 10.20.0.0/16 przez eth0
```

- **`OK`:** działa.
- **`UWAGA`:** program działa, ale klienci mogą gdzieś nie dotrzeć. Opis mówi dlaczego.
- **`BŁĄD`:** trzeba naprawić. Zwykle obok jest gotowe polecenie.

To samo sprawdza się samo co 15 minut. Ostrzeżenia zobaczysz przy następnym poleceniu `vpnctl`.

`doctor` sprawdza ustawienia i trasy, ale nie wysyła niczego do firmy. Czy firma odpowiada, sprawdzisz tylko z podłączonego laptopa.

Chcesz zobaczyć wszystko na własne oczy?

```bash
# 1 oznacza: przekazywanie włączone
cat /proc/sys/net/ipv4/ip_forward

# reguły vpnctl, na końcu jest masquerade,
# chyba że robi ją już Twoja zapora
sudo nft list table inet vpnctl

# cała konfiguracja OpenVPN
sudo vpnctl server-config
```

## Przekazywanie pakietów i maskarada

**Przekazywanie** pozwala serwerowi podawać pakiety z VPN dalej, do firmy lub internetu. **Maskarada** (NAT) sprawia, że firma widzi adres serwera, a nie adres z VPN.

**Kiedy się włączają?** Gdy ktoś ma dostać sieć firmową, DNS spoza serwera albo cały ruch przez VPN. Program najpierw mówi, co zmieni, i pyta o zgodę.

**Czy trzeba coś dodać na routerze w firmie?** Trasy powrotnej nie. Maskarada działa także wtedy, gdy przez VPN idą tylko wybrane sieci. Serwer za routerem potrzebuje za to przekierowania portu UDP 1194.

**A jeśli maskarada już jest?** Program sprawdza to przed dodaniem swojej. Gdy Twoja reguła na pewno obejmuje całą sieć VPN i wszystkie potrzebne kierunki, vpnctl nie doda drugiej. `doctor` pokaże wtedy, skąd jest ta reguła:

```
OK     przekazywanie pakietów i NAT: przekazywanie włączone, maskaradę robi tablica nat, łańcuch POSTROUTING, vpnctl nie dodaje drugiej
```

- Reguła Dockera obejmuje tylko kontenery, więc się nie liczy.
- Gdy nie ma pewności, program dodaje własną. Podwójna maskarada nie szkodzi, a jej brak odciąłby ludzi od firmy.
- Dodasz lub zmienisz swoją regułę później? Uruchom `sudo vpnctl network apply`, żeby program sprawdził to od nowa.
- Twoja reguła zniknie? `doctor` pokaże `BŁĄD`, a `sudo vpnctl network apply` doda własną. Dlatego upewnij się, że Twoja wraca po restarcie serwera.

**A jeśli przekazywanie już było włączone?** Zostaje włączone, także po wyłączeniu NAT w vpnctl. Tak samo, gdy na serwerze działa Docker.

**Czy przetrwa restart?** Tak. Najpierw wczytują się reguły, potem włącza się przekazywanie, a na końcu startuje OpenVPN.

**A moja zapora?** vpnctl ma własną tablicę i nie zmienia Twoich reguł. Jeśli ufw, Docker lub firewalld blokuje ruch, `doctor` poda polecenie do wpisania.

**Masz firewalld?** Domyślnie blokuje ruch z VPN do firmy. `doctor` pokaże wtedy `UWAGA` z tymi poleceniami, a po ich wykonaniu `OK`:

```bash
sudo firewall-cmd --permanent --new-zone=vpnctl
sudo firewall-cmd --permanent --zone=vpnctl \
  --add-interface=tun-vpnctl
sudo firewall-cmd --permanent --new-policy=vpnctl-sieci
sudo firewall-cmd --permanent --policy=vpnctl-sieci \
  --set-target=ACCEPT
sudo firewall-cmd --permanent --policy=vpnctl-sieci \
  --add-ingress-zone=vpnctl
sudo firewall-cmd --permanent --policy=vpnctl-sieci \
  --add-egress-zone=ANY
sudo firewall-cmd --reload
```

⚠️ Po tych poleceniach klienci VPN nie połączą się z usługami na samym serwerze, także przez SSH. Logujesz się na serwer przez VPN? **Przed** `--reload` dodaj:

```bash
sudo firewall-cmd --permanent --zone=vpnctl \
  --add-service=ssh
```

Kto dokąd ma dostęp, nadal pilnuje vpnctl. Otwórz też port VPN: `sudo firewall-cmd --permanent --add-port=1194/udp`, a potem jeszcze raz `--reload`.

⚠️ **Ubuntu 24.04 z cloud-init:** po restarcie firewalld czasem w ogóle nie wstaje, także bez vpnctl. Po każdym restarcie sprawdź: `systemctl is-active firewalld`. W próbach pomogło wyłączenie cloud-init: `sudo touch /etc/cloud/cloud-init.disabled`. Zrób to tylko, gdy serwer już go nie potrzebuje.

**Minus maskarady:** w dziennikach firmowych serwerów widać adres serwera VPN, a nie konkretnej osoby.

### Wolę zrobić NAT sam

```bash
sudo vpnctl network set --nat off
```

Wtedy sam odpowiadasz za:

- przekazywanie pakietów,
- maskaradę albo trasę do `10.203.47.0/24` na routerze firmowym,
- zaporę. vpnctl **przestaje pilnować**, kto dokąd ma dostęp.

`doctor` nadal powie, czy przekazywanie jest włączone, czy widać maskaradę i czy serwer ma trasy.

Program widzi reguły nftables, także te dodane przez ufw, firewalld i zwykłe `iptables`. Reguł z `iptables-legacy` nie zobaczy.

## Ustawienia OpenVPN

### Połączenie

- **`proto udp4`, `port 1194`:** UDP jest szybsze niż TCP w tunelu. Do serwera łączysz się przez IPv4.
- **`dev tun-vpnctl`:** stała nazwa karty VPN, żeby reguły zapory zawsze pasowały.
- **`server 10.203.47.0 … nopool`:** sieć VPN. `nopool` wyłącza losowe adresy, bo każde urządzenie ma stały.
- **`topology subnet`:** jedno urządzenie, jeden adres.
- **`keepalive 10 60`:** kontrola co 10 sekund. Klient łączy się od nowa po minucie ciszy, a serwer kończy martwą sesję po dwóch.

### Szyfrowanie

- **`tls-version-min 1.2`:** starsze wersje TLS są odrzucane.
- **`data-ciphers AES-256-GCM:CHACHA20-POLY1305`:** tylko dwa mocne szyfry. Drugi jest szybki na słabszych telefonach.
- **`dh none`:** klucze sesji powstają nowszą metodą (ECDH), więc plik DH jest zbędny.
- **`allow-compression no`:** kompresja w VPN ułatwia ataki.
- **`tls-crypt-v2`:** każde urządzenie ma własny dodatkowy klucz. Kto go nie ma, nie dostanie od serwera żadnej odpowiedzi.

### Kto może wejść

- **`verify-client-cert require`:** bez certyfikatu nikt nie wejdzie, nawet z dobrym hasłem.
- **`remote-cert-tls client`:** przyjmowane są tylko certyfikaty klienta.
- **`crl-verify`:** lista odwołanych certyfikatów.
- **`ccd-exclusive`:** urządzenie musi mieć swój plik na serwerze. Bez pliku nie wejdzie, nawet z ważnym certyfikatem.
- **`auth-user-pass-verify`:** każde logowanie sprawdza osobna usługa: blokadę, hasło i kod z telefonu.
- **`auth-user-pass-optional`:** pozwala na metodę z samym certyfikatem. O tym, czego wymagać od danego urządzenia, i tak decyduje usługa.
- **`auth-gen-token … external-auth`:** po zalogowaniu nie trzeba co godzinę podawać kodu. W pliku widać 168 godzin, czyli górną granicę. Naprawdę obowiązuje Twoje ustawienie, domyślnie 8 godzin.

### Uprawnienia

- **`user vpn-svc`, `group vpn-svc`:** po starcie OpenVPN nie działa jako root.
- **`persist-key`, `persist-tun`:** dzięki temu poradzi sobie po oddaniu uprawnień roota.
- **`management … unix`:** sterowanie przez plik na serwerze, tylko dla roota. Nie ma portu w sieci.
- **`script-security 2`:** potrzebne, żeby uruchomić sprawdzanie logowania.

### Reszta pliku

- **`ca`, `cert`, `key`, `client-config-dir`, `tmp-dir`:** gdzie leżą [pliki](PLIKI.md).
- **`push "route …"`:** wspólne sieci firmowe wysyłane klientom.
- **`status`, `verb 3`:** lista połączonych i zwykły poziom dziennika.

### Czego celowo nie ma

- **`client-to-client`:** ludzie w VPN nie widzą się nawzajem.
- **`duplicate-cn`:** jeden profil to jedno urządzenie.
- **TCP:** niektóre hotele i sieci gościnne blokują UDP. Tam VPN się nie połączy.

### Co dostaje klient

Sieci, DNS i cały ruch przez VPN serwer wysyła przy połączeniu, osobno dla każdego urządzenia. Dlatego po zmianie nie trzeba wydawać nowego profilu.

## Co możesz zmienić

- **Sieci, DNS, cały ruch:** [dla wszystkich](WDROZENIE.md#sieć-i-dns-dla-wszystkich) albo [dla jednej osoby](PRZYKLADY.md#kto-co-widzi).
- **Jak długo ważne jest logowanie:** `sudo vpnctl settings token-lifetime 12h`.
- **Port i sieć VPN:** podajesz [przy instalacji](POLECENIA.md#installpy).

Nie poprawiaj ręcznie pliku `/etc/openvpn/server/vpnctl.conf`. Program go nadpisze.

# Co i gdzie powstaje

Wszystko, co vpnctl zapisuje: gdzie, po co i kto może to czytać.

- [Najważniejsze](#najważniejsze)
- [Serwer: Twoje dane](#serwer-twoje-dane)
- [Serwer: pliki tworzone z danych](#serwer-pliki-tworzone-z-danych)
- [Serwer: program](#serwer-program)
- [Serwer: konta](#serwer-konta)
- [Serwer: usługi](#serwer-usługi)
- [Serwer: zapora i jądro](#serwer-zapora-i-jądro)
- [Serwer: pliki na chwilę](#serwer-pliki-na-chwilę)
- [Serwer: dziennik](#serwer-dziennik)
- [Maszyna CA](#maszyna-ca)
- [Twój komputer](#twój-komputer)
- [Co robisz sam według instrukcji](#co-robisz-sam-według-instrukcji)

Oznaczenia:

- 🔴 **tajne:** nie pokazuj nikomu i nie wysyłaj.
- 💾 **w kopii:** jest w [kopii zapasowej](WDROZENIE.md#kopia-zapasowa) z instrukcji.

Gdzie nie ma innej informacji, plik czyta tylko root.

## Najważniejsze

Na serwerze liczą się cztery miejsca. Resztę da się odtworzyć:

- `/etc/vpnctl`: ustawienia.
- `/etc/openvpn/private`: klucze serwera.
- `/var/lib/vpnctl`: lista ludzi i urządzeń, a przy jednym serwerze także CA.
- `/var/lib/vpn-auth`: hasła i kody z telefonów.

**vpnctl nie zmienia** haseł do systemu, konfiguracji SSH ani plików Twojej zapory.

## Serwer: Twoje dane

Tych plików nie da się odtworzyć bez kopii.

**`/etc/vpnctl/vpnctl.conf`** 💾
Ustawienia: adres serwera, port, sieci, DNS.

**`/etc/vpnctl/release.pub`** 💾
Klucz publiczny. Nim serwer sprawdza, czy aktualizacja jest od Ciebie. Nie jest tajny.

**`/var/lib/vpnctl/vpnctl.db`** 💾
Baza: ludzie, urządzenia, adresy, certyfikaty i historia zmian. Nie ma w niej haseł ani kluczy.

**`/var/lib/vpn-auth/passwords/`** 🔴 💾
Hasła do VPN w postaci skrótu, więc nie da się ich wprost odczytać. Czyta je usługa logowania.

**`/var/lib/vpn-auth/totp/`** 🔴 💾
Sekrety, z których telefon liczy kody. Czyta je usługa logowania. Kto je zdobędzie, może tworzyć kody.

**`/etc/openvpn/private/server.key`** 🔴 💾
Klucz prywatny serwera VPN.

**`/etc/openvpn/private/tc2-server.key`** 🔴 💾
Z niego powstaje dodatkowy klucz dla każdego urządzenia. Po jego utracie wszyscy potrzebują nowych profili.

**`/etc/openvpn/certificates/`** 💾
Pliki `ca.crt`, `server.crt` i `crl.pem`: certyfikat CA, certyfikat serwera i lista odwołanych. Nie są tajne. Czyta je OpenVPN, a listę odwołanych także usługa logowania.

**`/var/lib/vpnctl/pending/`** 🔴 💾
Klucze czekające na podpis CA i kody TOTP, których nikt jeszcze nie potwierdził. Zwykle pusty.

### Tylko gdy CA jest na serwerze

**`/var/lib/vpnctl/ca/ca.key`** 🔴 💾
Najważniejszy klucz: pozwala tworzyć nowe dostępy. Zaszyfrowany Twoim hasłem CA. Hasła nie ma nigdzie na dysku.

**`/var/lib/vpnctl/ca/ca.crt`** 💾
Certyfikat CA.

**`/var/lib/vpnctl/ca/state.json`** 💾
Co CA wydała i co odwołała.

Przy osobnej CA tego katalogu na serwerze nie ma.

## Serwer: pliki tworzone z danych

Program tworzy je sam i nadpisuje. Nie zmieniaj ich ręcznie. `sudo vpnctl audit` wykryje różnice.

**`/etc/openvpn/server/vpnctl.conf`** 💾
Konfiguracja OpenVPN. [Co znaczy każde ustawienie](USTAWIENIA-SERWERA.md#ustawienia-openvpn).

**`/etc/openvpn/ccd/`** 💾
Jeden plik na urządzenie: stały adres, sieci i DNS. Czyta je OpenVPN i usługa logowania.

**`/etc/openvpn/vpnctl-policy/`** 💾
Kto może się zalogować i jaką metodą: `devices/`, `users/` i `settings.json`. Bez haseł. Czyta je usługa logowania.

**`/etc/vpnctl/network.nft`** 💾
Reguły zapory i maskarada. Tylko gdy NAT prowadzi vpnctl.

**`/etc/vpnctl/network.sysctl`** 💾
Jeden wiersz, który włącza przekazywanie pakietów. Tylko gdy NAT prowadzi vpnctl.

**`/var/lib/vpnctl/network.live`** 💾
Zapis załadowanych reguł. Dzięki niemu `doctor` widzi, że ktoś je zmienił.

**`/var/lib/vpnctl/backup/`** 💾
Pięć ostatnich kopii samej bazy, robionych przed aktualizacją i powrotem do starej wersji. To **nie zastępuje** kopii zapasowej.

## Serwer: program

Czytać mogą wszyscy, zmieniać tylko root. Nie ma tu nic tajnego. Nie są w kopii, bo instalator odtworzy je z paczki.

- **`/opt/vpnctl/releases/`:** program, obecna i poprzednia wersja.
- **`/opt/vpnctl/current`** i **`/opt/vpnctl/previous`:** wskazują obecną i poprzednią wersję. `previous` pojawia się po aktualizacji.
- **`/opt/vpnctl/lock`:** pilnuje, żeby nie szły dwie aktualizacje naraz. Pusty, powstaje przy pierwszej.
- **`/usr/local/sbin/vpnctl`:** polecenie `vpnctl`.
- **`/usr/local/libexec/vpnctl/`:** dwa programy do sprawdzania logowania.
- **`/etc/pam.d/vpnctl-totp`:** sposób sprawdzania kodów z telefonu. Nie dotyczy logowania do systemu.
- **`/etc/tmpfiles.d/vpnctl.conf`:** tworzy katalog tymczasowy przy starcie systemu.

## Serwer: konta

Zakłada je instalator, więc przybywa wpisów w `/etc/passwd`, `/etc/group`, `/etc/shadow` i `/etc/gshadow`. Nie mają hasła i nikt nie może się na nie zalogować.

- **`vpn-svc`:** na nim działa OpenVPN.
- **`vpn-auth`:** na nim działa sprawdzanie logowania. Tylko ono, poza rootem, czyta hasła i kody.
- **`vpnctl-monitor`:** sama grupa, nie konto. Kto do niej należy, może czytać wynik kontroli stanu.

Pracownicy **nie dostają** kont w systemie. Są tylko w bazie vpnctl.

## Serwer: usługi

Pliki leżą w `/etc/systemd/system/`. Usługi włączają się same po restarcie serwera: odpowiadają za to dowiązania w podkatalogach `multi-user.target.wants`, `sockets.target.wants` i `timers.target.wants`.

- **`vpnctl-authd.socket`** i **`vpnctl-authd.service`:** sprawdzanie logowania.
- **`vpnctl-network.service`:** ładuje reguły i włącza przekazywanie. Działa tylko, gdy NAT prowadzi vpnctl.
- **`vpnctl-monitor.timer`** i **`vpnctl-monitor.service`:** kontrola stanu co 15 minut.
- **`vpnctl-export-clean.timer`** i **`vpnctl-export-clean.service`:** co 5 minut usuwa stare profile.
- **`openvpn-server@vpnctl.service.d/vpnctl.conf`:** mały dodatek do usługi OpenVPN. Sama usługa `openvpn-server@vpnctl` pochodzi z pakietu systemu.

## Serwer: zapora i jądro

Tylko gdy NAT prowadzi vpnctl:

- **Tablica nftables `inet vpnctl`:** maskarada i pilnowanie, kto dokąd ma dostęp. Maskarady nie dodaje, [gdy robi ją już Twoja zapora](USTAWIENIA-SERWERA.md#przekazywanie-pakietów-i-maskarada). Innych tablic program nie rusza.
- **`net.ipv4.ip_forward = 1`:** przekazywanie pakietów. Po wyłączeniu NAT wraca do stanu sprzed włączenia, chyba że potrzebuje go Docker lub coś podobnego.

Oprócz tego działający OpenVPN tworzy kartę sieciową **`tun-vpnctl`** i słucha na porcie UDP 1194.

## Serwer: pliki na chwilę

Leżą w `/run`, czyli w pamięci. Znikają po restarcie serwera i nie ma ich w kopii.

- 🔴 **`/run/vpnctl/export/`:** gotowe profile i kody QR do wydania. Znikają po 30 minutach.
- 🔴 **`/run/vpnctl/work/`:** pliki robocze w trakcie operacji. Potem pusty.
- **`/run/vpnctl/lock`:** pilnuje, żeby nie działały dwie operacje naraz.
- 🔴 **`/run/vpnctl-tmp/`:** OpenVPN zapisuje tu dane logowania na czas ich sprawdzenia. Potem zostają tylko małe pliki z wynikiem, bez hasła. Czyta go tylko `vpn-svc`.
- **`/run/vpnctl-auth/authd.sock`:** przez niego OpenVPN pyta usługę logowania.
- **`/run/vpnctl-monitor/status.json`:** wynik ostatniej kontroli. Czyta go grupa `vpnctl-monitor`.
- **`/run/openvpn-server/vpnctl.sock`** i **`vpnctl.status`:** sterowanie OpenVPN i lista połączonych.

Podczas aktualizacji powstaje też `/opt/vpnctl/.upgrade-…`. Program usuwa go na końcu.

## Serwer: dziennik

vpnctl nie ma własnych plików z logami. Są dwa miejsca:

- **Dziennik systemu:** logowania i odmowy. Są tam loginy, nazwy urządzeń i adresy, ale nigdy hasła ani kody. [Jak czytać](PROBLEMY.md).
- **Baza vpnctl:** historia, kto, kiedy i co zmienił. Program jej nie kasuje.

Kopia zapasowa zawiera bazę, ale nie dziennik systemu.

## Maszyna CA

Tylko przy [osobnej CA](START-OSOBNA-CA.md). Nic nie instaluje się w systemie, nie ma usług ani nowych kont. Wszystko leży w Twoim katalogu domowym i czytasz to tylko Ty.

**`~/vpnctl-ca/ca.key`** 🔴 💾
Klucz CA, zaszyfrowany Twoim hasłem.

**`~/vpnctl-ca/ca.crt`** 💾
Certyfikat CA.

**`~/vpnctl-ca/state.json`** 💾
Co CA wydała i co odwołała.

**`~/vpnctl-0.6.1/`** i paczka `.tar.gz`
Program. Nic tajnego.

**`zadanie.json`** i **`odpowiedz.json`**
Przenosisz je między serwerem a CA. Nie ma w nich kluczy prywatnych, są za to nazwy urządzeń. Po użyciu usuń.

Ta maszyna ma [osobną kopię zapasową](WDROZENIE.md#kopia-osobnej-ca).

## Twój komputer

Tu robisz paczki programu.

**`~/.config/vpnctl-release/release.key`** 🔴
Klucz do podpisywania paczek, zaszyfrowany Twoim hasłem. **Nie ma go w kopii serwera ani CA.** Skopiuj go sam w bezpieczne miejsce. Zgubiony da się [zastąpić nowym](PROBLEMY.md#zgubione-hasło-do-podpisywania-paczek).

**`~/.config/vpnctl-release/release.pub`**
Jego część publiczna. Trafia na serwer.

**`dist/`** w katalogu projektu
Gotowe paczki, ich podpisy i `release.pub`. Można je zrobić od nowa.

**Profile `.ovpn` i kody QR** 🔴
Jeśli pobierasz je do przekazania, usuń je zaraz potem. Profil ma w sobie klucz pracownika.

## Co robisz sam według instrukcji

Tych rzeczy nie tworzy program, tylko polecenia, które wklejasz:

- **Pakiety systemu** z kroku `apt install`, między innymi `openvpn`, `nftables` i `ufw`.
- **`/root/vpnctl-0.6.1/`** i paczka w Twoim katalogu na serwerze. Po instalacji można je usunąć.
- **Reguły ufw:** porty SSH i VPN oraz przepuszczanie `tun-vpnctl`.
- **`/etc/ssh/sshd_config.d/00-tylko-klucz.conf`:** jeśli wyłączysz logowanie hasłem.
- **`vpnctl-alarm.service`** i **`vpnctl-monitor.service.d/alarm.conf`** w `/etc/systemd/system/`: jeśli ustawisz własny alarm.
- 🔴 **`~/vpnctl-kopia.enc`:** kopia zapasowa, zaszyfrowana. Zabierz ją z serwera.
- 🔴 **`/root/vpnctl-odlozone/`:** poprzednie dane po odtworzeniu kopii. Usuń, gdy wszystko działa.

Usunięcia wszystkich danych program nie robi. [Wyłączenie VPN](WDROZENIE.md#wyłączenie-vpn) zostawia je na miejscu.

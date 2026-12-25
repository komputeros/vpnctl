# ADR-003: DNS, cały ruch przez VPN i brama z NAT

Data: 25.12.2026. Stan: przyjęte, od wersji 0.5.0. Decyzja właściciela projektu: klient ma dostawać DNS, a cały ruch ma móc iść przez VPN bez ręcznego ustawiania routingu.

Zmienia to wcześniejszą zasadę z PLAN.md, że vpnctl nie rusza przekazywania pakietów, zapory i NAT.

## Granice bramy

- Domyślnie wyłączona, także po aktualizacji z 0.4.0. Włącza ją `--nat on` albo ustawienie, które jej potrzebuje, po pokazaniu skutków i potwierdzeniu. `--nat off` zostawia sieć administratorowi.
- Własność vpnctl to tylko: tablica `inet vpnctl`, pliki `/etc/vpnctl/network.nft` i `network.sysctl` oraz usługa `vpnctl-network`. Cudzych reguł nie zmienia i nie czyści.
- Przed włączeniem zapamiętuje `ip_forward`. Przy wyłączeniu przywraca 0 tylko wtedy, gdy samo zmieniło 0 na 1 i nikt inny nie włącza go w plikach sysctl.
- Przekazywanie włącza się dopiero po załadowaniu reguł. Gdy reguł nie da się załadować, przekazywania też nie ma.
- Przeładowanie `nftables.service` czyści wszystkie tablice, dlatego nasza usługa ładuje się razem z nią.

`accept` w jednej tablicy nftables nie znosi `drop` w innej. vpnctl wykrywa cudze łańcuchy forward z polityką drop i podaje dokładne polecenie dla ufw, Dockera albo czystego nftables. Sam go nie wykonuje. Nie wykryje pojedynczej cudzej reguły `drop` w łańcuchu z polityką accept ani reguł starego `iptables-legacy`.

## Reguły

Dotyczą tylko ruchu przechodzącego przez serwer z interfejsu VPN i do niego. Ruchu do samego serwera nie obejmują, więc nie odetną SSH.

1. Klient do klienta: odrzucone. Połączenia rozpoczęte z zewnątrz do klientów: odrzucone.
2. Sieci z `routes`: dozwolone. Wskazane serwery DNS spoza nich: tylko port 53.
3. Pozostałe adresy prywatne, link-local i specjalne: odrzucone.
4. Internet: dozwolony tylko wtedy, gdy tryb full ma całość albo choć jedno urządzenie. To reguła wspólna, nie osobna dla urządzenia.

## Ustawienia klienta

Serwer wysyła je z pliku CCD urządzenia, więc istniejące profile się nie zmieniają, a zmiana nie wymaga restartu serwera. Wyjątkiem są sieci firmowe, zapisane od początku w konfiguracji serwera. `vpnctl-authd` nadal sprawdza adres z CCD, a w dalszych wierszach dopuszcza tylko opcje `push`, bez zmiany adresu.

- DNS: `dhcp-option DNS` i `DOMAIN`, bo rozumieją je wszystkie wersje. Zapytania zawsze idą przez tunel.
- Tryb full: `redirect-gateway def1 ipv6`, adres IPv6 z prywatnej puli i `block-ipv6`, zgodnie z przykładem w dokumentacji OpenVPN. Klient kieruje IPv6 do tunelu i odrzuca go u siebie. Pełnego IPv6 przez VPN nie ma.
- Tryb full z DNS: także `block-outside-dns` dla Windows. Inne systemy go pomijają.
- `block-local` nie jest używane, żeby domowe drukarki działały. Oznacza to brak ochrony przed atakami typu TunnelCrack w obcej sieci lokalnej.

## Dane i wycofanie

Format bazy się nie zmienił. Wyjątki urządzeń są w istniejącej tabeli `meta`, a ustawienia domyślne nie trafiają do pliku konfiguracji, żeby rozumiała go wersja 0.4.0. Wycofanie do 0.4.0 odmawia, dopóki działają nowe ustawienia: stara wersja odrzuciłaby logowania z rozszerzonym CCD.

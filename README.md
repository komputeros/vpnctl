# vpnctl

Zarządzanie klientami OpenVPN Community: urządzenia ze stałymi adresami, cztery metody logowania, własne ustawienia sieci dla każdego klienta. Polecenia i menu po polsku.

- **Logowanie:** certyfikat, a do niego hasło, kod TOTP albo oba.
- **Ruch:** jeden klient może kierować przez VPN cały ruch, a inny tylko wskazane sieci. Serwer pilnuje tego w zaporze i przekazuje klientom DNS.
- **CA:** na osobnej maszynie (zalecane) albo na serwerze VPN.
- **Zmiany:** blokada, zgubiony laptop, nowy telefon czy odejście pracownika to jedno polecenie i działa od razu.

**Wersja 0.6.0, sprawdzona w kontenerach** z Debianem 13, Ubuntu 24.04 i 26.04. Nadaje się do prób i pilotażu. Aplikacji OpenVPN Connect i pracy na prawdziwym serwerze jeszcze nie sprawdzono, szczegóły są w [stanie prac](docs/STATUS.md).

## Od czego zacząć

| Kim jesteś | Czytaj |
|---|---|
| Chcesz tylko wypróbować | [Laboratorium LXD](docs/SRODOWISKO.md#laboratorium-lxd), około 10 minut |
| Wdrażasz na serwerze | [Przygotowanie środowiska](docs/SRODOWISKO.md), potem [wdrożenie krok po kroku](docs/WDROZENIE.md) |
| Zarządzasz użytkownikami | [Przykłady](docs/PRZYKLADY.md), a w razie kłopotów [rozwiązywanie problemów](docs/PROBLEMY.md) |
| Łączysz się z VPN jako pracownik | [Instrukcja dla użytkownika](docs/UZYTKOWNIK.md) |
| Oceniasz bezpieczeństwo | [Architektura i model zagrożeń](docs/ARCHITEKTURA.md) |
| Zmieniasz kod | [Architektura](docs/ARCHITEKTURA.md), potem [rozwój i testy](docs/ROZWOJ.md) |

## Wszystkie dokumenty

**Część użytkowa**

- [Przygotowanie środowiska](docs/SRODOWISKO.md): serwer, maszyna CA, komputery, laboratorium
- [Wdrożenie](docs/WDROZENIE.md): od czystego systemu do pierwszego klienta, kopia, aktualizacja, odtworzenie
- [Przykłady](docs/PRZYKLADY.md): od potrzeby do wyniku
- [Polecenia, menu i ustawienia](docs/POLECENIA.md): pełny spis
- [Rozwiązywanie problemów](docs/PROBLEMY.md): objawy, komunikaty i kody
- [Instrukcja dla użytkownika VPN](docs/UZYTKOWNIK.md): do wysłania pracownikom

**Część techniczna**

- [Architektura](docs/ARCHITEKTURA.md): składniki, przebiegi, baza, zapora, model zagrożeń
- Decyzje: [logowanie](docs/ADR-001-auth.md), [CA, TOTP i wydania](docs/ADR-002-ca-i-wydania.md), [sieć](docs/ADR-003-siec.md)
- [Rozwój i testy](docs/ROZWOJ.md)
- [Stan prac i wyniki testów](docs/STATUS.md)
- [Pierwotny plan](PLAN.md)

## Najkrótszy przykład

Na działającym serwerze, z konta administratora:

```bash
sudo vpnctl add anna --device laptop --auth cert-pass-totp --traffic full
sudo vpnctl add piotr --device laptop --auth cert-pass-totp --routes 10.20.5.0/24
sudo vpnctl list
```

Anna ma cały ruch przez VPN, a Piotr tylko sieć `10.20.5.0/24`. To samo zrobisz w menu: `sudo vpnctl menu`.

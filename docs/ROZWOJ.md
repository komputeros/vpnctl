# Rozwój i testy

Dla osób zmieniających kod. Budowę programu opisuje [architektura](ARCHITEKTURA.md), a wyniki ostatnich testów [stan prac](STATUS.md).

## Zasady

- Python 3 bez zewnętrznych bibliotek. Kryptografię wykonują `openssl` i `openvpn`.
- Logika jest w `operations.py`. CLI i menu tylko pytają i pokazują wynik.
- Odbieranie dostępu zaczyna się od odmowy, a przyznawanie kończy zgodą. Każdy błąd oznacza mniej dostępu, nie więcej.
- Sekrety nie trafiają do argumentów, środowiska, dziennika ani bazy.
- `vpnctl_authd.py` i helper nie importują reszty programu i zostają małe.
- Decyzje projektowe zapisuj jako ADR: [logowanie](ADR-001-auth.md), [CA i wydania](ADR-002-ca-i-wydania.md), [sieć](ADR-003-siec.md). Pierwotne założenia są w [planie](../PLAN.md).
- Klucze, profile i hasła testowe leżą poza repozytorium.

## Gdzie co zmienić

| Zmiana | Miejsce |
|---|---|
| Nowe polecenie lub opcja | `cli.py`, logika w `operations.py`, opis w [poleceniach](POLECENIA.md). Bez opisu test nie przejdzie |
| Pozycja menu | `menu.py` i tabela menu |
| Format bazy | Nowy wpis na końcu `MIGRATIONS` w `registry.py`. Istniejących nie zmieniaj |
| Format polityki lub CCD | `policy.py` i `vpnctl_authd.py` razem. Starsza wersja demona odrzuci nieznany format |
| Reguły zapory | `access` i `ruleset` w `network.py` |
| Nowe ustawienie | `DEFAULTS` i `load` w `config.py`. Starsza wersja odrzuci nieznane ustawienie, więc sprawdź wycofanie |
| Etap operacji | Dodaj `self.step(...)`, wtedy testy przerwania go obejmą, i obsłuż go w `recover` |
| Nowy kod odmowy | `vpnctl_authd.py` i [tabela kodów](PROBLEMY.md#kody-odmowy-logowania) |

## Testy

`make test-unit` działa na hoście bez roota, w około minutę. Sprawdza też, czy dokumentacja zgadza się z kodem: polecenia, opcje, menu, ustawienia, kody błędów, linki i składnię poleceń `vpnctl` w przykładach.

Testy w kontenerach używają prawdziwego serwera i klienta OpenVPN. Najpierw przygotuj [laboratorium](SRODOWISKO.md#laboratorium-lxd). **Każdy z nich kasuje dane testowe wskazanego laboratorium.**

| Polecenie | Co sprawdza | Czas |
|---|---|---|
| `make lab-smoke ID=NUMER` | Tunel, stały adres, odmowy | 1 min |
| `make lab-auth ID=NUMER TOKENS=1` | Cztery metody logowania i próby obejścia. Bez `TOKENS` wariant bez tokenów | 5 min |
| `make lab-i2 ID=NUMER` | Polecenia i menu, CA na serwerze, przerwane operacje | 8 min |
| `make lab-i3 ID=NUMER` | Osobna CA, TOTP z pliku, alarmy, aktualizacja i wycofanie | 6 min |
| `make lab-net ID=NUMER` | DNS, NAT, izolacja, trzech różnych klientów naraz, cudza maskarada z iptables, nft i ufw, aktualizacje z 0.4.0, 0.5.0 i 0.6.0. `python3 lab/net.py --id NUMER --part zapory` sprawdza firewalld i Dockera, doinstalowując je w labie | 25 min |
| `make lab-token ID=NUMER` | Ważność logowania | 10 min |
| `make lab-examples ID=NUMER` | Każde polecenie z [przykładów](PRZYKLADY.md) i jego wynik | 13 min |
| `make lab-guide IMAGE=images:debian/13 CA=separate` | Dosłowna próba [Startu](START.md) i strony [po instalacji](WDROZENIE.md) na nowych kontenerach. `CA=separate` albo `local` | 10 min |
| `make lab-reneg ID=NUMER` | Pomiar odnowienia kluczy | 5 min |

Pomiar wpływu logowań na inne sesje (`make lab-auth ID=NUMER PART=measure`) uruchamiaj na nieobciążonym komputerze.

Laboratoria zapisują stan w `~/.local/state/vpnctl-lab/`. `make lab-guide` tworzy nowe i zostawia je do obejrzenia, usuń je przez `make lab-destroy ID=NUMER`.

## Wydanie

1. Zmień `__version__` w `src/vpnctl/__init__.py` i numer w obu instrukcjach [Startu](START.md).
2. Uruchom testy na wszystkich trzech systemach i zapisz wyniki w [stanie prac](STATUS.md).
3. Zapisz zmiany w Git. `make release` buduje paczkę tylko z zapisanego commitu.
4. `make release` podpisuje paczkę. Klucz tworzysz raz, przez `make release-key`.

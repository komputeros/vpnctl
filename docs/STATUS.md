# Stan prac

Data: 24.12.2026. Gotowe: laboratorium, logowanie, rejestr, polecenia i menu (L0–L2, I1, I2) oraz minimalny instalator z [instrukcją wdrożenia](WDROZENIE.md). Etap I3 nie jest rozpoczęty. To prototyp po testach w kontenerach. Braki przed produkcją wymienia „Zanim wdrożysz” w instrukcji.

## Środowisko

Host: Linux Mint 22.3, jądro 6.8.0-163, LXD 6.10.3 (snap), bez sudo. Każdy lab to trzy nieuprzywilejowane kontenery: `srv`, `c1`, `c2`. TUN działa bez zmian uprawnień. Moduł DCO jest niedostępny.

| | Ubuntu 24.04.5 | Ubuntu 26.04.1 | Debian 13 |
|---|---|---|---|
| Lab | e5d914 | 5d9314 | f3526a |
| openvpn | 2.6.19 | 2.7.0 | 2.6.14 |
| openssl | 3.0.13 | 3.5.5 | 3.5.10 |
| easy-rsa | 3.1.7 | 3.2.5 | 3.2.2 |
| libpam-google-authenticator | 20191231 | 20250213 | 20191231 |

## Wyniki końcowe: I1, I2 i instrukcja

Kod: commit `c2a02a6`, vpnctl 0.3.0. Commit `11219b8` zmienia tylko sprzątanie w skrypcie laboratorium, a vpnctl jest ten sam. Na nim wykonano testy vpnctl na Ubuntu 24.04, testy ważności logowania i pomiary M01.

| Testy | Ubuntu 24.04 | Ubuntu 26.04 | Debian 13 |
|---|---|---|---|
| Jednostkowe, na hoście | 57 z 57 | – | – |
| Logowanie: macierz 4 × 4, A01–A07, kontrole | 2 × 88 z 88 | 2 × 88 z 88 | 2 × 88 z 88 |
| vpnctl (`make lab-i2`) | 89 z 89 | 89 z 89 | 89 z 89 |
| Ważność logowania i A10 (`make lab-token`) | 12 z 12 | 12 z 12 | 12 z 12 |
| M01: wpływ logowań na inną sesję | PASS, przerwa do 0,26 s | PASS, przerwa do 0,21 s | PASS, przerwa do 0,24 s |
| Instrukcja wdrożenia na czystym systemie | 31 z 31 | NOT RUN | 31 z 31 |

Logowanie sprawdzono dwa razy: z tokenami sesji i bez nich.

Zestaw vpnctl obejmuje A08 (usunięta, nieczytelna, uszkodzona i nieważna CRL podczas pracy), A09, N01–N07, P04, S02–S04, menu i wszystkie polecenia. P01–P03, S01 i S05 są sprawdzone częściowo, ich pełna wersja należy do I3 i I4. Test ważności obejmuje skrócenie i wydłużenie czasu przy trwających sesjach, 75 s bez sieci i restart OpenVPN (A10).

**NOT RUN:** S06–S08, klient na hoście, OpenVPN Connect na Windows, Androidzie i iOS, IPv6, serwer poza kontenerem.

### Błędy znalezione i naprawione

- Nagłe przerwanie podpisu certyfikatu psuło bazę Easy-RSA. vpnctl naprawia ją teraz sam.
- Przy braku pliku CRL OpenVPN używał listy z pamięci. Teraz logowanie jest odrzucane.
- Dwa polecenia naraz dawały błąd listy sesji, a rozłączenie przy obciążeniu mogło zgłosić niepowodzenie. Wykryte na `ebf70e0` (Ubuntu 26.04: 76 PASS, 2 przerwane grupy).
- Paczka wydania miała prawo zapisu dla grupy, więc instalator ją odrzucał.
- Instrukcja odtwarzania kopii przenosiła dwa katalogi o tej samej nazwie w jedno miejsce.

## Wyniki L0–L2

Rozbicie testów logowania. Wyniki są jednakowe na wszystkich trzech systemach. L0 i L1 pochodzą z wcześniejszego etapu i nie były powtarzane na wersji końcowej:

| Testy | PASS | FAIL | BLOCKED | Uwagi |
|---|---|---|---|---|
| L0: TUN, sieć, wersje | 3 z 3 systemów | 0 | 0 | |
| L1: tunel, stały IP, odmowy, sprzątanie | 7 z 7 | 0 | 0 | |
| Macierz 4 × 4 | 16 z 16 | 0 | 0 | Osobno z tokenami i bez nich |
| A01–A07 | 59 z 59 | 0 | 0 | A01: 5, A02: 2, A03: 6, A04: 16, A05: 5, A06: 11, A07: 14. Z tokenami i bez nich |
| Kontrole pozytywne | 12 z 12 | 0 | 0 | Z tokenami i bez nich |
| M01: wpływ 4 logowań na inną sesję | 1 z 1 | 0 | 0 | Największa przerwa 0,21–0,26 s |
| Renegocjacja z TOTP | zmierzona | – | – | Tylko Ubuntu 24.04, wyniki w ADR-001 |

Wcześniejsze niepowodzenia, już naprawione:

- Odroczona odpowiedź przy renegocjacji przerywała ruch na około 10 s.
- Czekanie helpera na wynik skrótu hasła wstrzymywało inne sesje do 1 s (M01 FAIL w 3 z 6 przebiegów).
- Pozostałe błędy dotyczyły testów: wygasły kod TOTP, dwa testy na jednym urządzeniu i sesja, którą serwer zamyka dopiero 5 s po rozłączeniu.

Wszystkie testy używają prawdziwego klienta OpenVPN w kontenerze. Przy odmowie A02–A07 sprawdzany jest kod przyczyny z dziennika serwera i brak sesji, a przy A01 komunikat OpenVPN. Wyjątki:

- Przy niedziałającym demonie nie ma kodu przyczyny, więc dowodem jest AUTH_FAILED u klienta i brak sesji.
- Pusty login zatrzymuje sam klient. Odmowę serwera sprawdza test jednostkowy.
- S05 sprawdzono częściowo: journal serwera, plik statusu i katalog tymczasowy. Pełny S05 obejmuje też JSON, kopie i archiwa z dalszych etapów.

## Uruchamianie

```bash
make test-unit
make lab-new IMAGE=ubuntu:24.04     # albo images:debian/13, ubuntu:26.04
make lab-status
make lab-smoke ID=<id>              # L1
make lab-auth ID=<id> TOKENS=1      # L2; bez TOKENS wariant bez tokenów
make lab-reneg ID=<id>              # pomiar renegocjacji
make lab-i2 ID=<id>                 # I1 i I2: vpnctl z prawdziwym klientem, około 8 min
make lab-token ID=<id>              # ważność tokenu i A10, około 10 min
make lab-guide IMAGE=images:debian/13  # dosłowna próba instrukcji na nowych kontenerach, około 5 min
make lab-stop ID=<id>
make lab-destroy ID=<id>            # tylko własne kontenery, po sprawdzeniu oznaczenia
```

Klucze testowe i stan labów leżą poza repozytorium, w `~/.local/state/vpnctl-lab/`. Pomiar M01 (`PART=measure`) uruchamiaj na nieobciążonym hoście.

## Decyzje do podjęcia przed I3

1. Miejsce klucza CA. Na razie leży na serwerze VPN bez hasła (`--local-ca`). Bezpieczniejsza jest osobna maszyna.
2. Odświeżanie CRL przy osobnej CA. Teraz robi to codziennie zegar na serwerze. CRL jest ważna 30 dni, a po jej wygaśnięciu serwer odrzuci wszystkie nowe połączenia.
3. Ważność starego profilu po wymianie klucza. Teraz stary przestaje działać od razu.
4. Sposób rejestracji TOTP u pracowników zdalnych. Teraz kod QR widać tylko na terminalu administratora.

Decyzja o tokenach zapadła: 8 godzin z możliwością zmiany ([ADR-001](ADR-001-auth.md)).

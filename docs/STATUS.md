# Stan prac

Data: 24.12.2026. @@ETAP@@ To prototyp laboratoryjny, nie wersja do wdrożenia.

## Środowisko

Host: Linux Mint 22.3, jądro 6.8.0-163, LXD 6.10.3 (snap), bez sudo. Każdy lab to trzy nieuprzywilejowane kontenery: `srv`, `c1`, `c2`. TUN działa bez zmian uprawnień. Moduł DCO jest niedostępny.

| | Ubuntu 24.04.5 | Ubuntu 26.04.1 | Debian 13 |
|---|---|---|---|
| Lab | e5d914 | 5d9314 | f3526a |
| openvpn | 2.6.19 | 2.7.0 | 2.6.14 |
| openssl | 3.0.13 | 3.5.5 | 3.5.10 |
| easy-rsa | 3.1.7 | 3.2.5 | 3.2.2 |
| libpam-google-authenticator | 20191231 | 20250213 | 20191231 |

@@I2@@
## Wyniki L0–L2

Końcowe przebiegi z 24.12.2026 na jednej wersji kodu autoryzacji, wyniki jednakowe na wszystkich trzech systemach:

| Testy | PASS | FAIL | BLOCKED | Uwagi |
|---|---|---|---|---|
| L0: TUN, sieć, wersje | 3 z 3 systemów | 0 | 0 | |
| L1: tunel, stały IP, odmowy, sprzątanie | 7 z 7 | 0 | 0 | |
| Macierz 4 × 4 | 16 z 16 | 0 | 0 | Osobno z tokenami i bez nich |
| A01–A07 | 59 z 59 | 0 | 0 | A01: 5, A02: 2, A03: 6, A04: 16, A05: 5, A06: 11, A07: 14. Z tokenami i bez nich |
| Kontrole pozytywne | 12 z 12 | 0 | 0 | Z tokenami i bez nich |
| M01: wpływ 4 logowań na inną sesję | 1 z 1 | 0 | 0 | Największa przerwa 0,23–0,42 s |
| Renegocjacja z TOTP | zmierzona | – | – | Tylko Ubuntu 24.04, wyniki w ADR-001 |
| Testy jednostkowe (L2) | 11 z 11 | 0 | 0 | Na hoście |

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
make lab-i2 ID=<id>                 # I1 i I2: vpnctl z prawdziwym klientem, około 5 min
make lab-token ID=<id>              # ważność tokenu i A10, około 9 min
make lab-stop ID=<id>
make lab-destroy ID=<id>            # tylko własne kontenery, po sprawdzeniu oznaczenia
```

Klucze testowe i stan labów leżą poza repozytorium, w `~/.local/state/vpnctl-lab/`. Pomiar M01 (`PART=measure`) uruchamiaj na nieobciążonym hoście.

## Decyzje do podjęcia przed I3

1. Miejsce klucza CA. Na razie Easy-RSA działa na serwerze VPN jako adapter testowy (`vpnctl init --local-ca`). To nie jest wybór produkcyjny.
2. Sposób odświeżania CRL. Testowa CRL jest ważna 30 dni, a po jej wygaśnięciu serwer odrzuci wszystkie nowe połączenia.
3. Ważność starego profilu po wymianie klucza. Teraz stary przestaje działać od razu.
4. Sposób rejestracji TOTP u pracowników zdalnych. Teraz kod QR widać tylko na terminalu administratora.

Decyzja o tokenach zapadła: 8 godzin z możliwością zmiany ([ADR-001](ADR-001-auth.md)).

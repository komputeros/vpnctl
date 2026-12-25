# Stan prac

Data: 25.12.2026. Gotowe: laboratorium, logowanie, rejestr, polecenia i menu, CA w dwóch wariantach, TOTP dla osób zdalnych, alarmy oraz podpisane wydania z aktualizacją i wycofaniem (L0–L2, I1–I3, większość I4 i I5). [Instrukcja wdrożenia](WDROZENIE.md) obejmuje oba warianty CA. Wszystko sprawdzono w kontenerach, nie na docelowym serwerze.

## Środowisko

Host: Linux Mint 22.3, jądro 6.8.0-163, LXD 6.10.3 (snap), bez sudo. Każdy lab to nieuprzywilejowane kontenery `srv`, `c1`, `c2`, a przy osobnej CA także `ca`. TUN działa bez zmian uprawnień. Moduł DCO jest niedostępny.

| | Ubuntu 24.04.5 | Ubuntu 26.04.1 | Debian 13 |
|---|---|---|---|
| Lab | c96f30 | 5d9314 | f3526a |
| openvpn | 2.6.19 | 2.7.0 | 2.6.14 |
| openssl | 3.0.13 | 3.5.5 | 3.5.10 |
| libpam-google-authenticator | 20191231 | 20250213 | 20191231 |

Lab e5d914 (Ubuntu 24.04) ma nadal wersję 0.3.0 i jest do prób ręcznych.

## Wyniki końcowe

Kod: commit `d6fe8a4`, vpnctl 0.4.0. Późniejsze commity zmieniają tylko jeden test jednostkowy i dokumentację.

| Testy | Ubuntu 24.04 | Ubuntu 26.04 | Debian 13 |
|---|---|---|---|
| Jednostkowe, na hoście | 63 z 63 | – | – |
| L1: tunel, stały IP, odmowy | 7 z 7 | 7 z 7 | 7 z 7 |
| Logowanie, z tokenami i bez (`make lab-auth`) | 2 × 88 z 88 | 2 × 88 z 88 | 2 × 88 z 88 |
| CA na serwerze, polecenia i menu (`make lab-i2`) | 89 z 89 | 89 z 89 | 89 z 89 |
| Osobna CA, TOTP z pliku, alarmy, aktualizacja (`make lab-i3`) | 53 z 53 | 53 z 53 | 53 z 53 |
| Ważność logowania i A10 (`make lab-token`) | 12 z 12 | 12 z 12 | 12 z 12 |
| M01: wpływ logowań na inną sesję | PASS | PASS | PASS |
| Instrukcja, osobna CA | 51 z 51 | NOT RUN | 51 z 51 |
| Instrukcja, CA na serwerze | 41 z 41 | NOT RUN | 41 z 41 |

W pierwszym przebiegu kompletu jeden test jednostkowy zakończył się błędem z powodu literówki w samym teście. Po poprawce cały zestaw jednostkowy przeszedł.

| Scenariusz planu | Wynik | Co sprawdzono |
|---|---|---|
| P01 | PASS | `renew`, `rekey`, `rekey --lost`: stały IP, stary certyfikat odrzucony |
| P02 | PASS | Maszyna CA wyłączona, a w wariancie lokalnym brak hasła: dostęp odebrany od razu, unieważnienie po powrocie |
| P03 | PASS | Usuwanie po terminie, brak kopii kluczy klienta po przerwanym wydaniu |
| P04 | PASS | Blokada konta z dwiema sesjami |
| S03 | PASS | SIGKILL w trakcie dodawania i importu, także przerwana aktualizacja |
| S06 | PASS | Instalacja, aktualizacja, wycofanie, zepsute wydanie, zły podpis. Blokady i unieważnienia zostają |
| S07 | PASS | Logowanie przy wyłączonej maszynie CA, z zainstalowanego wydania. Komputera administratora nie wyłączano, bo steruje testem |
| S01, S05 | częściowo | Konta usług, zwykły użytkownik i grupa monitoringu; dziennik, argv, środowisko, baza i pliki |

**NOT RUN:** S08, klient na hoście, OpenVPN Connect na Windows, Androidzie i iOS, IPv6, serwer poza kontenerem, próba odtworzenia ze starszej kopii, przejście z CA lokalnej na osobną (krok 14 instrukcji jest tylko opisany).

### Błędy znalezione i naprawione w tym etapie

- Instalator tworzył `/usr/local/libexec` z prawami 700. Na czystym Ubuntu 24.04 każde logowanie było odrzucane. `doctor` teraz to sprawdza.
- Po przerwaniu wydania w chwili przełączenia nowy certyfikat trafiał na listę do unieważnienia.
- Po zabitym imporcie lub aktualizacji zostawały katalogi robocze.
## Rozbicie testów logowania (L0–L2)

Rozbicie testów logowania. Wyniki są jednakowe na wszystkich trzech systemach. L0 pochodzi z wcześniejszego etapu:

| Testy | PASS | FAIL | BLOCKED | Uwagi |
|---|---|---|---|---|
| L0: TUN, sieć, wersje | 3 z 3 systemów | 0 | 0 | |
| L1: tunel, stały IP, odmowy, sprzątanie | 7 z 7 | 0 | 0 | |
| Macierz 4 × 4 | 16 z 16 | 0 | 0 | Osobno z tokenami i bez nich |
| A01–A07 | 59 z 59 | 0 | 0 | A01: 5, A02: 2, A03: 6, A04: 16, A05: 5, A06: 11, A07: 14. Z tokenami i bez nich |
| Kontrole pozytywne | 12 z 12 | 0 | 0 | Z tokenami i bez nich |
| M01: wpływ 4 logowań na inną sesję | 1 z 1 | 0 | 0 | Największa przerwa 0,28–0,31 s |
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
make lab-i2 ID=<id>                 # vpnctl z CA na serwerze i prawdziwym klientem, około 8 min
make lab-token ID=<id>              # ważność tokenu i A10, około 10 min
make lab-i3 ID=<id>                 # osobna CA, TOTP z pliku, alarmy, aktualizacja, około 6 min
make lab-guide IMAGE=images:debian/13 CA=separate  # dosłowna próba instrukcji, CA=separate albo local, około 7 min
make lab-stop ID=<id>
make lab-destroy ID=<id>            # tylko własne kontenery, po sprawdzeniu oznaczenia
```

Klucze testowe i stan labów leżą poza repozytorium, w `~/.local/state/vpnctl-lab/`. Pomiar M01 (`PART=measure`) uruchamiaj na nieobciążonym hoście.

# Stan prac

Data: 25.12.2026. Gotowe: laboratorium, logowanie, rejestr, polecenia i menu, CA w dwóch wariantach, TOTP dla osób zdalnych, alarmy, podpisane wydania z aktualizacją i wycofaniem (L0–L2, I1–I3, większość I4 i I5) oraz sieci, DNS i tryb ruchu ustawiane wspólnie i osobno dla każdego urządzenia. Obie instrukcje [Startu](START.md) i strona [po instalacji](WDROZENIE.md) są sprawdzone dosłownie. Wszystko sprawdzono w kontenerach, nie na docelowym serwerze.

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

vpnctl 0.6.1. Wiersze bez dopisku sprawdzono na 0.6.1, pozostałe na 0.6.0 (commit `b963d8d`) i nie były powtarzane, bo 0.6.1 nie zmienia logowania. Sieć, firewalld i Docker, osobną CA na Debianie i pierwszy Start sprawdzono na commicie `748679b`. Potem w programie zmieniło się tylko czytanie plików CCD przy dwóch poleceniach naraz; na tej wersji przeszły testy jednostkowe, polecenia na trzech systemach, osobna CA na obu Ubuntu i drugi Start.

| Testy | Ubuntu 24.04 | Ubuntu 26.04 | Debian 13 |
|---|---|---|---|
| Jednostkowe, na hoście | 92 z 92 | – | – |
| L1: tunel, stały IP, odmowy (0.6.0) | 7 z 7 | 7 z 7 | 7 z 7 |
| Logowanie, z tokenami i bez (`make lab-auth`, 0.6.0) | 2 × 88 z 88 | 2 × 88 z 88 | 2 × 88 z 88 |
| CA na serwerze, polecenia i menu (`make lab-i2`) | 89 z 89 | 89 z 89 | 89 z 89 |
| Osobna CA, TOTP z pliku, alarmy, aktualizacja (`make lab-i3`) | 54 z 54 | 54 z 54 | 54 z 54 |
| Sieć wspólna i osobna dla urządzeń (`make lab-net`) | 73 z 73 | 75 z 75 | 73 z 73 |
| firewalld i Docker na serwerze (`lab/net.py --part zapory`) | 11 z 11 | 11 z 11 | 11 z 11 |
| Ważność logowania i A10 (`make lab-token`, 0.6.0) | 12 z 12 | 12 z 12 (powtórka) | 12 z 12 |
| M01: wpływ logowań na inną sesję (0.6.0) | PASS | PASS | PASS |
| Przykłady z dokumentacji (`make lab-examples`, 0.6.0) | 50 z 50 | NOT RUN | NOT RUN |
| Start: jeden serwer, potem przejście na osobną CA (Debian: 0.6.0) | 84 z 84 | NOT RUN | 84 z 84 |
| Start: osobna CA, potem przejście na jeden serwer (Debian: 0.6.0) | 101 z 101 | NOT RUN | 101 z 101 |

Na Ubuntu 26.04 A10 w pierwszym przebiegu nie przeszedł (11 z 12), bo test sprawdzał wynik przed powrotem klienta. Po poprawieniu testu, bez zmiany programu, wynik to 12 z 12.

| Scenariusz planu | Wynik | Co sprawdzono |
|---|---|---|
| P01 | PASS | `renew`, `rekey`, `rekey --lost`: stały IP, stary certyfikat odrzucony |
| P02 | PASS | Maszyna CA wyłączona, a w wariancie lokalnym brak hasła: dostęp odebrany od razu, unieważnienie po powrocie |
| P03 | PASS | Usuwanie po terminie, brak kopii kluczy klienta po przerwanym wydaniu |
| P04 | PASS | Blokada konta z dwiema sesjami |
| S03 | PASS | SIGKILL w trakcie dodawania i importu, także przerwana aktualizacja |
| S06 | PASS | Instalacja, aktualizacja, wycofanie, zepsute wydanie, zły podpis. Blokady i unieważnienia zostają. Także prawdziwe 0.4.0 → 0.6.0 → 0.4.0 i 0.5.0 → 0.6.0 → 0.5.0, a przy cudzej maskaradzie 0.6.0 → 0.6.1 → 0.6.0 |
| S07 | PASS | Logowanie przy wyłączonej maszynie CA, z zainstalowanego wydania. Komputera administratora nie wyłączano, bo steruje testem |
| S01, S05 | częściowo | Konta usług, zwykły użytkownik i grupa monitoringu; dziennik, argv, środowisko, baza i pliki |

### Sieć wspólna

Firmę i internet udaje przestrzeń sieciowa w kontenerze serwera, bez trasy do podsieci VPN. Sprawdzono z prawdziwymi klientami:

- DNS, domena i trasy docierają do klienta z niezmienionym profilem. OpenVPN 2.7 sam ustawia DNS w systemie, 2.6 z terminala nie.
- W trybie full cały ruch IPv4 idzie przez serwer. IPv6, który wcześniej działał poza VPN, jest zatrzymany. Powrót do split przywraca oba.
- Klienci nie widzą siebie nawzajem. Inna sieć prywatna i 169.254.169.254 są zablokowane. Połączenia do samego serwera działają.
- Brama wraca po restarcie serwera i po przeładowaniu `nftables.service`. Z ufw działa po poleceniu, które podaje `doctor`.
- Wyłączenie usuwa tablicę, pliki i przekazywanie, a cudze reguły zostają bez zmian. Przekazywanie włączone wcześniej przez kogoś innego też zostaje.
- Internet przez VPN z włączonym ufw potwierdziła też próba instrukcji, z prawdziwym adresem w internecie.

### Każde urządzenie osobno (0.6.0)

Trzy połączone naraz prawdziwe klienty: pierwszy split z siecią A, drugi full, trzeci split z siecią B.

- Każdy dociera tylko do swoich sieci i swojego DNS, także po ręcznym dodaniu tras do tunelu. Internet ma tylko klient full.
- Zmiana jednego urządzenia nie przerywa innych sesji i nie restartuje serwera. Profil zostaje ten sam.
- Gdy nft zwraca błąd, zostają stare reguły, a dostęp się nie poszerza. `recover` kończy zmianę.
- Blokada i usunięcie kasują adres z zapory. Nowe urządzenie z adresem po urządzeniu full nie ma internetu.
- `audit` wykrywa ręczną zmianę załadowanych reguł.
- Po restarcie serwera wszystko działa tak samo. Aktualizacja z 0.5.0 nie zmienia plików i nie przerywa sesji.
- W 0.5.0 klient split z ręczną trasą wychodził do internetu, gdy ktokolwiek miał full. Test potwierdził to na 0.5.0, a w 0.6.0 jest to zablokowane.

### Cudza maskarada i zapory (0.6.1)

- Istniejąca maskarada z `iptables`, nft, ufw albo firewalld: vpnctl nie dodaje drugiej i nie zmienia cudzych reguł. Reguła tylko dla Dockera, innego interfejsu albo samego TCP się nie liczy.
- Cudza reguła znika: `doctor` pokazuje `BŁĄD`, a `network apply` dodaje własną. Gdy tamta wraca, własna znika. Restart serwera niczego nie psuje.
- Blokada firewalld daje `UWAGA` i nie cofa aktualizacji. Po poleceniach z `doctor` klient dociera do firmy, także po restarcie.
- Z prawdziwym Dockerem klient dociera do firmy po poleceniach z `doctor`. Wyłączenie bramy zostawia przekazywanie, którego Docker potrzebuje.
- Na Ubuntu 24.04 z cloud-init firewalld czasem nie wstaje po restarcie, także przy wyłączonych usługach vpnctl. Próbę firewalld robiono tam z wyłączonym cloud-init.
- Polecenia vpnctl czekają na siebie do 30 s. Przy sześciu ciągach poleceń naraz jedno czasem się nie doczekało i zakończyło komunikatem „Trwa inna operacja”. Próby używają teraz trzech ciągów.

Ograniczenie: klient Linux z całkiem wyłączonym IPv6 nie połączy się w trybie full bez wiersza `pull-filter` z instrukcji.

**NOT RUN:** S08, klient na hoście, OpenVPN Connect na Windows, Androidzie i iOS (w tym DNS i blokada IPv6), IPv6 do serwera, serwer poza kontenerem, WireGuard obok bramy, próba odtworzenia ze starszej kopii, odtworzenie na innym serwerze.

## Rozbicie testów logowania (L0–L2)

Rozbicie testów logowania. Wyniki są jednakowe na wszystkich trzech systemach. L0 pochodzi z wcześniejszego etapu:

| Testy | PASS | FAIL | BLOCKED | Uwagi |
|---|---|---|---|---|
| L0: TUN, sieć, wersje | 3 z 3 systemów | 0 | 0 | |
| L1: tunel, stały IP, odmowy, sprzątanie | 7 z 7 | 0 | 0 | |
| Macierz 4 × 4 | 16 z 16 | 0 | 0 | Osobno z tokenami i bez nich |
| A01–A07 | 59 z 59 | 0 | 0 | A01: 5, A02: 2, A03: 6, A04: 16, A05: 5, A06: 11, A07: 14. Z tokenami i bez nich |
| Kontrole pozytywne | 12 z 12 | 0 | 0 | Z tokenami i bez nich |
| M01: wpływ 4 logowań na inną sesję | 1 z 1 | 0 | 0 | Największa przerwa 0,25–0,31 s |
| Renegocjacja z TOTP | zmierzona | – | – | Tylko Ubuntu 24.04, wyniki w ADR-001 |

Wcześniejsze niepowodzenia, już naprawione:

- Odroczona odpowiedź przy renegocjacji przerywała ruch na około 10 s.
- Czekanie helpera na wynik skrótu hasła wstrzymywało inne sesje do 1 s (M01 FAIL w 3 z 6 przebiegów).
- Pozostałe błędy dotyczyły testów: wygasły kod TOTP, dwa testy na jednym urządzeniu i sesja, którą serwer zamyka dopiero 5 s po rozłączeniu.

Wszystkie testy używają prawdziwego klienta OpenVPN w kontenerze. Przy odmowie A02–A07 sprawdzany jest kod przyczyny z dziennika serwera i brak sesji, a przy A01 komunikat OpenVPN. Wyjątki:

- Przy niedziałającym demonie nie ma kodu przyczyny, więc dowodem jest AUTH_FAILED u klienta i brak sesji.
- Pusty login zatrzymuje sam klient. Odmowę serwera sprawdza test jednostkowy.
- S05 sprawdzono częściowo: journal serwera, plik statusu i katalog tymczasowy. Pełny S05 obejmuje też JSON, kopie i archiwa z dalszych etapów.

Testy i ich uruchamianie opisuje [rozwój i testy](ROZWOJ.md#testy).

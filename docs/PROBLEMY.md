# Rozwiązywanie problemów

Polecenia wykonujesz na **SERWERZE, z konta administratora**, chyba że podano inaczej.

## Zacznij tutaj

```bash
sudo vpnctl doctor
sudo vpnctl audit
sudo vpnctl sessions
sudo journalctl -u vpnctl-authd --since -15min -o cat
sudo journalctl -u openvpn-server@vpnctl --since -15min -o cat
```

| Polecenie | Odpowiada na pytanie |
|---|---|
| `doctor` | Czy działają usługi, certyfikaty i brama |
| `audit` | Czy pliki i zapora zgadzają się z bazą |
| `sessions` | Czy klient jest połączony |
| Dziennik `vpnctl-authd` | Dlaczego logowanie odrzucono |
| Dziennik `openvpn-server@vpnctl` | Czy klient w ogóle dotarł do serwera |

Jeden wiersz dziennika `vpnctl-authd` to jedna decyzja. Haseł ani kodów w nim nie ma:

```
decision=deny reason=password_wrong cn=anna-laptop user=anna mode=cert-pass-totp session=Initial ms=310
```

## Klient się nie łączy

| Objaw u klienta | Sprawdzenie | Przyczyna | Naprawa |
|---|---|---|---|
| Długie łączenie, `TLS key negotiation failed to occur within 60 seconds` | W dzienniku serwera nie ma śladu próby | Port UDP nie dociera do serwera albo w profilu jest zły adres | Otwórz UDP 1194 w ufw, u dostawcy i na routerze. Sprawdź wiersz `remote` w profilu |
| To samo, ale w dzienniku serwera jest `tls-crypt` lub `TLS Error` | `sudo vpnctl list` | Profil z innej instalacji albo sprzed wymiany kluczy serwera | Wydaj nowy: `sudo vpnctl rekey anna-laptop` |
| To samo, a w dzienniku serwera jest `certificate revoked` | `sudo vpnctl list` | Stary profil po `rekey`, `renew` albo usunięciu | Klient ma użyć nowego profilu |
| `AUTH_FAILED` | Kod `reason=` w dzienniku `vpnctl-authd` | Zależy od kodu | [Tabela niżej](#kody-odmowy-logowania) |
| `AUTH_FAILED`, a w dzienniku `vpnctl-authd` nic nie ma | `systemctl status vpnctl-authd.socket` | Usługa logowania nie działa. Wtedy nikt się nie zaloguje | `sudo systemctl restart vpnctl-authd.socket` |
| Nikt nie może się połączyć, w dzienniku `CRL has expired` | `sudo vpnctl ca status` | Od 180 dni nie było podpisu CA | [Nowa CRL](PRZYKLADY.md#nowa-crl) |
| Nagle pyta o hasło i kod | `sudo vpnctl settings show` | Minął czas ważności logowania, serwer był restartowany albo zmieniono hasło | To normalne. Czas zmienia [`settings token-lifetime`](PRZYKLADY.md#jak-często-pytać-o-hasło-i-kod) |
| Dwa urządzenia rozłączają się nawzajem | `sudo vpnctl sessions` | Ten sam profil na dwóch urządzeniach | Dodaj [drugie urządzenie](PRZYKLADY.md#kilka-urządzeń-jednej-osoby) |
| `can't add IPv6` na Linuksie | – | IPv6 jest wyłączony w systemie, a urządzenie ma tryb `full` | Dopisz w profilu `pull-filter ignore "ifconfig-ipv6"` |

## Kody odmowy logowania

Pole `reason=` w dzienniku `vpnctl-authd`.

### Błąd użytkownika

| Kod | Przyczyna | Naprawa |
|---|---|---|
| `password_wrong` | Złe hasło | Poprawić, ostatecznie `sudo vpnctl passwd LOGIN` |
| `totp_rejected` | Zły, użyty lub spóźniony kod | Poczekać na następny. Sprawdź czas w telefonie i `timedatectl` na serwerze |
| `otp_format` | Kod nie ma 6 cyfr | Wpisać 6 cyfr z aplikacji, bez spacji |
| `login_mismatch` | Zły login | Wpisać login z `vpnctl list`, małymi literami |
| `credentials_missing` | Puste hasło lub kod | Podać wszystkie dane |
| `unexpected_credentials` | Klient wysłał login lub hasło, a metoda to `cert` | Usunąć w aplikacji zapisane dane, użyć profilu bez zmian |
| `challenge_format` | Hasło i kod przyszły w innej postaci, niż przewiduje metoda | Użyć profilu z serwera bez zmian. Jeśli to się powtarza, aplikacja może nie obsługiwać osobnego pola na kod |
| `password_format` | Za długie hasło albo znaki niedrukowalne | Wpisać ręcznie zamiast wklejać |
| `rate_limited` | 3 nieudane próby urządzenia albo 10 użytkownika w 30 s | Odczekać pół minuty |

### Dostęp odebrany lub nieaktualny

| Kod | Przyczyna | Naprawa |
|---|---|---|
| `device_disabled` | Urządzenie zablokowane albo czeka na nowy profil po zgubieniu | `sudo vpnctl device enable URZĄDZENIE` albo dokończ podpis CA |
| `user_disabled` | Konto zablokowane | `sudo vpnctl user enable LOGIN` |
| `device_unknown` | Urządzenie usunięte lub jeszcze nieaktywne | `sudo vpnctl list`, `sudo vpnctl ca status` |
| `certificate_not_approved` | Stary profil po wymianie klucza | Zaimportować nowy profil |
| `token_expired` | Minął czas ważności logowania | Zalogować się ponownie |
| `token_not_bound`, `token_invalid` | Restart usługi albo zmiana hasła, TOTP lub metody | Zalogować się ponownie |
| `totp_unavailable` | TOTP unieważniony albo niepotwierdzony | `sudo vpnctl mfa status LOGIN`, potem `mfa confirm` albo `mfa enroll` |
| `password_unavailable` | Użytkownik nie ma hasła | `sudo vpnctl passwd LOGIN` |

### Problem na serwerze

| Kod | Przyczyna | Naprawa |
|---|---|---|
| `crl_unavailable` | Brak pliku CRL albo jest uszkodzony | Nowy podpis CA, potem `sudo vpnctl audit` |
| `ccd_invalid` | Plik w `/etc/openvpn/ccd` zmieniony ręcznie | `sudo vpnctl network apply` |
| `policy_unreadable`, `mode_unknown`, `user_unknown` | Plik polityki uszkodzony lub zmieniony ręcznie | `sudo vpnctl audit`. Pliki urządzenia odtwarza `device disable`, a potem `device enable`, a konta `user disable` i `user enable` |
| `settings_missing`, `settings_invalid` | Brak lub błąd `settings.json` | `sudo vpnctl settings token-lifetime 8h` |
| `password_hash_invalid` | Uszkodzony zapis hasła | `sudo vpnctl passwd LOGIN` |
| `totp_permissions` | Plik TOTP ma złego właściciela lub prawa | `sudo vpnctl mfa reset LOGIN` |
| `pam_unavailable` | Brak `/etc/pam.d/vpnctl-totp` albo modułu PAM | `sudo /opt/vpnctl/current/install.py install` |
| `identity_missing`, `request_invalid`, `peer_not_allowed`, `internal_error` | Nieoczekiwane dane od OpenVPN lub błąd programu | `sudo vpnctl doctor`, dziennik obu usług. Powtórna instalacja tej samej wersji naprawia pliki programu |

## Połączony, ale coś nie działa

| Objaw | Sprawdzenie | Przyczyna | Naprawa |
|---|---|---|---|
| Klient widzi tylko `10.203.47.1` | `sudo vpnctl network device anna-laptop` | Urządzenie nie ma żadnej sieci | [Ustaw sieci](PRZYKLADY.md#sieć) |
| Sieci są ustawione, a nic nie dociera | `sudo vpnctl doctor`, wiersz „brama VPN” | Inna zapora blokuje ruch. `doctor` podaje potrzebne polecenie | Np. `sudo ufw route allow in on tun-vpnctl` |
| `Destination administratively prohibited` lub „Packet filtered” | `sudo vpnctl show anna` | Cel jest poza sieciami urządzenia | Dodaj sieć albo zostaw blokadę |
| Jeden adres firmowy nie działa, reszta tak | Adres domowej sieci klienta | Dom i firma używają tej samej sieci | [Konflikt z siecią domową](WDROZENIE.md#konflikt-z-siecią-domową) |
| Adresy działają, nazwy nie | U klienta: ustawienia DNS | OpenVPN 2.6 na Linuksie z terminala nie ustawia DNS | NetworkManager albo `openvpn-systemd-resolved`, zobacz [ograniczenia](WDROZENIE.md#ograniczenia-po-stronie-klienta) |
| W trybie `full` nie ma internetu | `sudo vpnctl doctor`, na serwerze `ping 1.1.1.1` | Zapora albo sam serwer nie ma internetu | Jak wyżej |
| Zmiana sieci nie działa u klienta | `sudo vpnctl network device anna-laptop` | Klient jeszcze się nie połączył ponownie | `sudo vpnctl disconnect anna-laptop` |
| Klienci VPN nie widzą siebie nawzajem | – | Tak ma być | Nie da się tego włączyć |

## Administrator dostaje błąd

| Komunikat | Przyczyna | Naprawa |
|---|---|---|
| `Uruchom jako root, np. przez sudo.` | Brak uprawnień | Dodaj `sudo` |
| `Metoda logowania nie ma wartości domyślnej.` | Brak `--auth` lub `--device` | Podaj obie opcje |
| `… Potwierdź opcją --yes.` | Skrypt bez terminala | Dodaj `--yes` |
| `Nieprawidłowe hasło CA.` | Literówka | Program pyta trzy razy. Zapomnianego hasła nie da się odzyskać |
| `Urządzenie … już istnieje.` | Nazwa zajęta | Inna nazwa albo `rekey` |
| `Adres … jest zajęty lub wycofany` | Adres po usuniętym urządzeniu | Inny adres albo `sudo vpnctl ip release ADRES` |
| `Brak wolnych adresów w puli.` | Pula wyczerpana | Zwolnij wycofane adresy albo poszerz pulę w [pliku ustawień](POLECENIA.md#plik-ustawień) |
| `Trwa inna operacja vpnctl.` | Drugie polecenie działa równolegle | Spróbuj za chwilę |
| `Serwer nie ma jeszcze certyfikatu CA.` | Nieskończona instalacja z osobną CA | [Krok 5 wdrożenia](WDROZENIE.md#5-ca-na-osobnej-maszynie) |
| `Żądanie zawiera certyfikat SERWERA.` | `vpnctl-ca sign` bez zgody na certyfikat serwera | Jeśli go zamawiasz, dodaj `--allow-server`. Jeśli nie, nie podpisuj |
| `Odcisk CA się nie zgadza.` | Odpowiedź z innej CA | Nie importuj. Ustal, skąd jest plik |
| `Ta odpowiedź jest starsza niż ostatnio zaimportowana.` | Stary plik odpowiedzi | Nowy eksport i podpis |
| `CRL jest z przyszłości` | Zegary maszyny CA i serwera się różnią | Ustaw czas, podpisz ponownie |
| `Kod jest nieprawidłowy albo starszy niż 2 minuty.` | `mfa confirm` za późno | Poproś o aktualny kod |
| `NAT w vpnctl jest wyłączony` | Ustawiono `--nat off` | `sudo vpnctl network set --nat on` albo własna zapora |
| `Podpis paczki jest nieprawidłowy.` | Uszkodzona lub obca paczka | Prześlij ponownie paczkę i plik `.sig` |
| Profil zniknął z `/run/vpnctl/export` | Minęło 30 minut albo serwer był restartowany | `sudo vpnctl rekey URZĄDZENIE` |

## Przerwana operacja

Kod wyjścia 6 albo ostrzeżenie „Przerwana operacja” oznacza, że trzeba coś dokończyć. Dostęp jest wtedy co najwyżej mniejszy niż powinien.

1. `sudo vpnctl audit` pokaże numer operacji i gotowe polecenie.
2. Wykonaj je, np. `sudo vpnctl recover --operation 3f2a9c81d0be`.
3. Jeśli `recover` poda następny krok, wykonaj go. Zablokowane urządzenie odblokuj sam.
4. Jeszcze raz `sudo vpnctl audit`.

Co dokładnie robi `recover`, opisuje [architektura](ARCHITEKTURA.md#operacje-wieloetapowe-i-naprawa).

## Kody z audit

| Kod | Znaczenie | Naprawa |
|---|---|---|
| `operation_incomplete` | Przerwana operacja | Polecenie z komunikatu |
| `ccd_missing`, `ccd_mismatch` | Plik adresu lub sieci inny niż w bazie | `mismatch`: `sudo vpnctl network apply`. `missing`: `device disable`, potem `device enable` |
| `policy_missing`, `policy_mismatch` | Plik urządzenia inny niż w bazie | `device disable`, potem `device enable` |
| `user_policy_missing`, `user_policy_mismatch` | Plik konta inny niż w bazie | `user disable`, potem `user enable` |
| `settings_missing`, `settings_mismatch` | Czas ważności logowania inny niż w ustawieniach | `sudo vpnctl settings token-lifetime 8h` |
| `firewall` | Reguły zapory zmienione lub niezaładowane | Polecenie z komunikatu, zwykle `sudo vpnctl network apply` |
| `ccd_unknown`, `policy_unknown`, `ccd_default` | Obcy plik w katalogu vpnctl | Sprawdź, skąd się wziął, i usuń |
| `ccd_unreadable`, `ip_conflict` | Nieczytelny plik albo dwa pliki z tym samym adresem | Usuń obcy plik z `/etc/openvpn/ccd` |
| `network_unknown` | Ustawienia sieci bez urządzenia | Nie daje dostępu. Zachowaj kopię bazy i zgłoś błąd programu |
| `certificate_missing`, `certificate_expired` | Brak ważnego certyfikatu | `sudo vpnctl rekey URZĄDZENIE` |
| `credential_missing` | Brak hasła lub TOTP | `sudo vpnctl passwd LOGIN` albo `sudo vpnctl mfa enroll LOGIN` |
| `crl_expired`, `crl_invalid`, `crl_incomplete` | CRL nieaktualna, uszkodzona lub niepełna | Nowy [podpis CA](PRZYKLADY.md#nowa-crl) |
| `ca_missing`, `ca_mismatch`, `ca_unknown` | Lokalna CA i baza się różnią, np. po odtworzeniu starej kopii | `ca_mismatch`: `sudo vpnctl ca sign`. Pozostałe wyjaśnij, zanim cokolwiek podpiszesz |
| `ca_mode` | Ustawienie CA nie pasuje do obecności klucza na serwerze | Przywróć `ca.mode`. Jeśli klucz pojawił się niespodziewanie, potraktuj to jak włamanie |
| `server_certificate`, `server_key` | Brak certyfikatu serwera albo nie pasuje do klucza | Powtórz ostatni `ca import` albo `ca sign` |
| `permissions` | Zbyt szerokie albo złe prawa pliku | Popraw według [tabeli w kroku 7](WDROZENIE.md#7-kontrola-uprawnień) |

## Kody z monitor

Pole `code` w `/run/vpnctl-monitor/status.json`.

| Kod | Znaczenie | Naprawa |
|---|---|---|
| `crl_expiring`, `crl_unreadable` | CRL kończy się za 30 dni lub mniej albo jej brak | Nowy podpis CA |
| `ca_expiring`, `ca_unreadable` | CA kończy się za 180 dni lub mniej | Zaplanuj nową CA i nowe profile |
| `server_expiring`, `server_unreadable` | Certyfikat serwera kończy się za 30 dni lub mniej | `sudo vpnctl ca renew-server`, podpis, restart OpenVPN |
| `client_expiring` | Certyfikat użytkownika kończy się za 7 dni lub mniej | `sudo vpnctl rekey URZĄDZENIE` |
| `ca_requests_waiting` | Żądanie czeka ponad 3 dni | Podpis CA |
| `revocations_waiting` | Unieważnienie czeka ponad 7 dni. Dostęp jest już zablokowany | Podpis CA |
| `operation_interrupted` | Przerwana operacja | [Jak wyżej](#przerwana-operacja) |
| `service_down`, `service_failed` | Usługa nie działa | `journalctl -u NAZWA`, potem `systemctl restart NAZWA` |
| `gateway` | Brama nie działa albo blokuje ją inna zapora | Polecenie z komunikatu |

„Kontrola stanu nie działa od ponad godziny” oznacza, że stoi `vpnctl-monitor.timer`. Uruchom go: `sudo systemctl restart vpnctl-monitor.timer`.

## Podejrzenie włamania

| Co przejęto | Co zrobić |
|---|---|
| Profil lub laptop | `sudo vpnctl rekey URZĄDZENIE --lost`, nowe hasło |
| Hasło lub telefon | `sudo vpnctl passwd LOGIN`, `sudo vpnctl mfa reset LOGIN` |
| Konto administratora lub root serwera, osobna CA | Odłącz serwer, zbuduj go od nowa. Sprawdź listę wydanych certyfikatów na maszynie CA |
| Root serwera z lokalną CA albo maszyna CA | Nowa CA i nowe profile dla wszystkich |

## Zgłoszenie problemu

Dołącz wersję (`vpnctl --version`), wynik `sudo vpnctl doctor`, `sudo vpnctl audit` i wiersze dziennika z czasu problemu. Zawierają loginy, nazwy urządzeń i adresy, więc przejrzyj je przed wysłaniem. **Nigdy nie wysyłaj** profili `.ovpn`, kodów QR, bazy ani kopii zapasowej.

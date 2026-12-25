# Rozwiązywanie problemów

Polecenia wpisujesz na 🖥️ **serwerze**, na swoim koncie z `sudo`.

## Zacznij tutaj

```bash
sudo vpnctl doctor
sudo vpnctl audit
```

`doctor` mówi, czy wszystko działa, a `audit`, czy nikt nie zmienił plików. Często od razu podają gotowe polecenie.

Ktoś nie może się zalogować? Zobacz powód:

```bash
sudo journalctl -u vpnctl-authd --since -15min -o cat
```

Szukaj słowa `reason=`, np. `reason=password_wrong`. Co oznacza, jest [niżej](#kody-odmowy-logowania). Haseł w tym dzienniku nie ma.

Nie ma tam nic? Zobacz, czy klient w ogóle dotarł do serwera:

```bash
sudo journalctl -u openvpn-server@vpnctl --since -15min -o cat
```

## Klient się nie łączy

**Długo czeka, potem `TLS key negotiation failed`**

- W dzienniku serwera nic nie ma: port UDP 1194 jest zamknięty albo w profilu jest zły adres. Sprawdź zaporę, router i dostawcę.
- W dzienniku jest `certificate revoked`: to stary profil. Klient ma użyć nowego.
- W dzienniku jest `tls-crypt` lub `TLS Error`: profil jest z innej instalacji. Wydaj nowy: `sudo vpnctl rekey anna-laptop`.

**`AUTH_FAILED`**

- Sprawdź [powód w dzienniku](#kody-odmowy-logowania).
- Dziennik jest pusty: usługa logowania nie działa. Pomoże `sudo systemctl restart vpnctl-authd.socket`.

**Nikt nie może się połączyć**

- W dzienniku jest `CRL has expired`: od 180 dni nikt nie odświeżył listy. Zrób to teraz: [jeden serwer](START-JEDEN-SERWER.md#pamiętaj-co-3-miesiące), [osobna CA](START-OSOBNA-CA.md#pamiętaj-co-3-miesiące).

**Nagle pyta o hasło i kod**

- To normalne po 8 godzinach, po restarcie serwera i po zmianie hasła. [Czas można zmienić](PRZYKLADY.md#rzadsze-pytanie-o-hasło).

**Co chwilę się rozłącza**

- Ten sam profil działa na dwóch urządzeniach. [Daj drugiemu własny](PRZYKLADY.md#drugie-urządzenie-tej-samej-osoby).

**`can't add IPv6` na Linuksie**

- Dopisz w profilu wiersz `pull-filter ignore "ifconfig-ipv6"`.

## Połączony, ale coś nie działa

Najpierw zobacz, co osoba ma ustawione:

```bash
sudo vpnctl network device anna-laptop
```

- **Nie widzi firmy:** nie ma sieci na liście. [Ustaw ją](PRZYKLADY.md#kto-co-widzi).
- **Internet działa, a firma nie:** ma `full` bez sieci firmowej. Dodaj `--routes` z siecią.
- **Sieci są, a nic nie dociera:** blokuje inna zapora. `doctor` poda polecenie, zwykle `sudo ufw route allow in on tun-vpnctl`. Przy [firewalld](USTAWIENIA-SERWERA.md#przekazywanie-pakietów-i-maskarada) poleceń jest kilka. Czasem serwer sam nie ma trasy do firmy, o tym też powie `doctor`.
- **`Destination administratively prohibited`:** tego adresu nie ma na liście sieci tej osoby.
- **Nie działa część adresów w firmie:** [ta sama sieć w domu i w firmie](WDROZENIE.md#konflikt-z-siecią-domową).
- **Adresy działają, nazwy nie:** klient nie ustawił DNS. [Dotyczy głównie Linuksa](WDROZENIE.md#ograniczenia-po-stronie-klienta).
- **Zmiana nie działa:** rozłącz klienta, sam połączy się ponownie: `sudo vpnctl disconnect anna-laptop`.
- **Ludzie w VPN nie widzą się nawzajem:** tak ma być.

## Program pokazuje błąd

- **`Uruchom jako root, np. przez sudo.`** Dopisz `sudo`.
- **`Metoda logowania nie ma wartości domyślnej.`** Dopisz `--auth`, np. `--auth cert-pass`.
- **`Potwierdź opcją --yes.`** W skrypcie dopisz `--yes`.
- **`Nieprawidłowe hasło CA.`** Spróbuj jeszcze raz. Zapomnianego hasła CA nie da się odzyskać.
- **`Trwa inna operacja vpnctl.`** Poczekaj chwilę i powtórz.
- **`Brak wolnych adresów w puli.`** Zwolnij adresy po odejściach: `sudo vpnctl ip list`, potem `ip release`.
- **`Kod jest nieprawidłowy albo starszy niż 2 minuty.`** Poproś o aktualny kod.
- **`NAT w vpnctl jest wyłączony`** Włącz go: `sudo vpnctl network set --nat on`.
- **`Podpis paczki jest nieprawidłowy.`** Wyślij paczkę i plik `.sig` jeszcze raz.
- **Profil zniknął:** minęło 30 minut. Wydaj nowy: `sudo vpnctl rekey anna-laptop`.

Tylko przy osobnej CA:

- **`Serwer nie ma jeszcze certyfikatu CA.`** Dokończ [kroki 6 i 7](START-OSOBNA-CA.md#6-zatwierdź-serwer).
- **`Żądanie zawiera certyfikat SERWERA.`** Zamawiasz certyfikat serwera? Dopisz `--allow-server`. Jeśli nie, nie podpisuj.
- **`Odcisk CA się nie zgadza.`** Nie wczytuj tego pliku. Ustal, skąd jest.
- **`Ta odpowiedź jest starsza niż ostatnio zaimportowana.`** Zrób nowe zadanie i podpisz je.
- **`CRL jest z przyszłości`** Ustaw zegar maszyny CA i podpisz jeszcze raz.

## Kody odmowy logowania

Pole `reason=` w dzienniku `vpnctl-authd`.

### Błąd użytkownika

| Kod | Co się stało i co zrobić |
|---|---|
| `password_wrong` | Złe hasło. Poprawić, ostatecznie `sudo vpnctl passwd LOGIN` |
| `totp_rejected` | Zły, użyty lub spóźniony kod. Poczekać na następny. Sprawdź czas w telefonie i `timedatectl` na serwerze |
| `otp_format` | Kod nie ma 6 cyfr. Wpisać 6 cyfr z aplikacji, bez spacji |
| `login_mismatch` | Zły login. Wpisać login z `vpnctl list`, małymi literami |
| `credentials_missing` | Puste hasło lub kod. Podać wszystkie dane |
| `unexpected_credentials` | Klient wysłał login lub hasło, a metoda to `cert`. Usunąć w aplikacji zapisane dane, użyć profilu bez zmian |
| `challenge_format` | Hasło i kod przyszły w innej postaci, niż przewiduje metoda. Użyć profilu z serwera bez zmian. Jeśli to się powtarza, aplikacja może nie obsługiwać osobnego pola na kod |
| `password_format` | Za długie hasło albo znaki niedrukowalne. Wpisać ręcznie zamiast wklejać |
| `rate_limited` | 3 nieudane próby urządzenia albo 10 użytkownika w 30 s. Odczekać pół minuty |

### Dostęp odebrany lub nieaktualny

| Kod | Co się stało i co zrobić |
|---|---|
| `device_disabled` | Urządzenie zablokowane albo czeka na nowy profil po zgubieniu. `sudo vpnctl device enable URZĄDZENIE` albo dokończ podpis CA |
| `user_disabled` | Konto zablokowane. `sudo vpnctl user enable LOGIN` |
| `device_unknown` | Urządzenie usunięte lub jeszcze nieaktywne. `sudo vpnctl list`, `sudo vpnctl ca status` |
| `certificate_not_approved` | Stary profil po wymianie klucza. Zaimportować nowy profil |
| `token_expired` | Minął czas ważności logowania. Zalogować się ponownie |
| `token_not_bound`, `token_invalid` | Restart usługi albo zmiana hasła, TOTP lub metody. Zalogować się ponownie |
| `totp_unavailable` | TOTP unieważniony albo niepotwierdzony. `sudo vpnctl mfa status LOGIN`, potem `mfa confirm` albo `mfa enroll` |
| `password_unavailable` | Użytkownik nie ma hasła. `sudo vpnctl passwd LOGIN` |

### Problem na serwerze

| Kod | Co się stało i co zrobić |
|---|---|
| `crl_unavailable` | Brak pliku CRL albo jest uszkodzony. Nowy podpis CA, potem `sudo vpnctl audit` |
| `ccd_invalid` | Plik w `/etc/openvpn/ccd` zmieniony ręcznie. `sudo vpnctl network apply` |
| `policy_unreadable`, `mode_unknown`, `user_unknown` | Plik polityki uszkodzony lub zmieniony ręcznie. `sudo vpnctl audit`. Pliki urządzenia odtwarza `device disable`, a potem `device enable`, a konta `user disable` i `user enable` |
| `settings_missing`, `settings_invalid` | Brak lub błąd `settings.json`. `sudo vpnctl settings token-lifetime 8h` |
| `password_hash_invalid` | Uszkodzony zapis hasła. `sudo vpnctl passwd LOGIN` |
| `totp_permissions` | Plik TOTP ma złego właściciela lub prawa. `sudo vpnctl mfa reset LOGIN` |
| `pam_unavailable` | Brak `/etc/pam.d/vpnctl-totp` albo modułu PAM. `sudo /opt/vpnctl/current/install.py install` |
| `identity_missing`, `request_invalid`, `peer_not_allowed`, `internal_error` | Nieoczekiwane dane od OpenVPN lub błąd programu. `sudo vpnctl doctor`, dziennik obu usług. Powtórna instalacja tej samej wersji naprawia pliki programu |

## Przerwana operacja

Kod wyjścia 6 albo ostrzeżenie „Przerwana operacja” oznacza, że trzeba coś dokończyć. Dostęp jest wtedy co najwyżej mniejszy niż powinien.

1. `sudo vpnctl audit` pokaże numer operacji i gotowe polecenie.
2. Wykonaj je, np. `sudo vpnctl recover --operation 3f2a9c81d0be`.
3. Jeśli `recover` poda następny krok, wykonaj go. Zablokowane urządzenie odblokuj sam.
4. Jeszcze raz `sudo vpnctl audit`.

Co dokładnie robi `recover`, opisuje [architektura](ARCHITEKTURA.md#operacje-wieloetapowe-i-naprawa).

## Kody z audit

| Kod | Co się stało i co zrobić |
|---|---|
| `operation_incomplete` | Przerwana operacja. Polecenie z komunikatu |
| `ccd_missing`, `ccd_mismatch` | Plik adresu lub sieci inny niż w bazie. `mismatch`: `sudo vpnctl network apply`. `missing`: `device disable`, potem `device enable` |
| `policy_missing`, `policy_mismatch` | Plik urządzenia inny niż w bazie. `device disable`, potem `device enable` |
| `user_policy_missing`, `user_policy_mismatch` | Plik konta inny niż w bazie. `user disable`, potem `user enable` |
| `settings_missing`, `settings_mismatch` | Czas ważności logowania inny niż w ustawieniach. `sudo vpnctl settings token-lifetime 8h` |
| `firewall` | Reguły zapory zmienione lub niezaładowane. Polecenie z komunikatu, zwykle `sudo vpnctl network apply` |
| `ccd_unknown`, `policy_unknown`, `ccd_default` | Obcy plik w katalogu vpnctl. Sprawdź, skąd się wziął, i usuń |
| `ccd_unreadable`, `ip_conflict` | Nieczytelny plik albo dwa pliki z tym samym adresem. Usuń obcy plik z `/etc/openvpn/ccd` |
| `network_unknown` | Ustawienia sieci bez urządzenia. Nie daje dostępu. Zachowaj kopię bazy i zgłoś błąd programu |
| `certificate_missing`, `certificate_expired` | Brak ważnego certyfikatu. `sudo vpnctl rekey URZĄDZENIE` |
| `credential_missing` | Brak hasła lub TOTP. `sudo vpnctl passwd LOGIN` albo `sudo vpnctl mfa enroll LOGIN` |
| `crl_expired`, `crl_invalid`, `crl_incomplete` | CRL nieaktualna, uszkodzona lub niepełna. Odśwież CRL |
| `ca_missing`, `ca_mismatch`, `ca_unknown` | Lokalna CA i baza się różnią, np. po odtworzeniu starej kopii. `ca_mismatch`: `sudo vpnctl ca sign`. Pozostałe wyjaśnij, zanim cokolwiek podpiszesz |
| `ca_mode` | Ustawienie CA nie pasuje do obecności klucza na serwerze. Przywróć `ca.mode`. Jeśli klucz pojawił się niespodziewanie, potraktuj to jak włamanie |
| `server_certificate`, `server_key` | Brak certyfikatu serwera albo nie pasuje do klucza. Powtórz ostatni `ca import` albo `ca sign` |
| `permissions` | Zbyt szerokie albo złe prawa pliku. Popraw według [listy](WDROZENIE.md#uprawnienia-dla-dociekliwych) |

## Kody z monitor

Pole `code` w `/run/vpnctl-monitor/status.json`.

| Kod | Co się stało i co zrobić |
|---|---|
| `crl_expiring`, `crl_unreadable` | CRL kończy się za 30 dni lub mniej albo jej brak. Nowy podpis CA |
| `ca_expiring`, `ca_unreadable` | CA kończy się za 180 dni lub mniej. Zaplanuj nową CA i nowe profile |
| `server_expiring`, `server_unreadable` | Certyfikat serwera kończy się za 30 dni lub mniej. `sudo vpnctl ca renew-server`, podpis, restart OpenVPN |
| `client_expiring` | Certyfikat użytkownika kończy się za 7 dni lub mniej. `sudo vpnctl rekey URZĄDZENIE` |
| `ca_requests_waiting` | Żądanie czeka ponad 3 dni. Podpis CA |
| `revocations_waiting` | Unieważnienie czeka ponad 7 dni. Dostęp jest już zablokowany. Podpis CA |
| `operation_interrupted` | Przerwana operacja. [Jak wyżej](#przerwana-operacja) |
| `service_down`, `service_failed` | Usługa nie działa. `journalctl -u NAZWA`, potem `systemctl restart NAZWA` |
| `gateway` | Brama nie działa albo blokuje ją inna zapora. Polecenie z komunikatu |
| `network` | Serwer nie ma trasy do którejś sieci albo przy wyłączonym NAT nie przekazuje pakietów, albo firewalld zatrzymuje ruch z VPN. [Jak to sprawdzić](USTAWIENIA-SERWERA.md#sprawdź-to-na-serwerze) |

„Kontrola stanu nie działa od ponad godziny” oznacza, że stoi `vpnctl-monitor.timer`. Uruchom go: `sudo systemctl restart vpnctl-monitor.timer`.

## Zgubione hasło do podpisywania paczek

VPN działa dalej, a ludzie niczego nie zauważą. Nie zrobisz tylko nowej paczki. Zgubionego hasła nie da się odzyskać, więc zrób nowy klucz i pokaż go serwerowi.

💻 **Twój komputer**, w katalogu projektu:

```bash
mv ~/.config/vpnctl-release ~/.config/vpnctl-release-stary
make release-key
make release
scp dist/release.pub jan@vpn.firma.pl:
```

🖥️ **Serwer**:

```bash
sudo install -m 644 release.pub /etc/vpnctl/release.pub
```

Bez tego serwer odrzuci paczki podpisane nowym kluczem. Dalej [aktualizuj jak zwykle](WDROZENIE.md#aktualizacja).

## Podejrzenie włamania

| Co przejęto | Co zrobić |
|---|---|
| Profil lub laptop | `sudo vpnctl rekey URZĄDZENIE --lost`, nowe hasło |
| Hasło lub telefon | `sudo vpnctl passwd LOGIN`, `sudo vpnctl mfa reset LOGIN` |
| Konto administratora lub root serwera, osobna CA | Odłącz serwer, zbuduj go od nowa. Sprawdź listę wydanych certyfikatów na maszynie CA |
| Root serwera z lokalną CA albo maszyna CA | Nowa CA i nowe profile dla wszystkich |

## Zgłoszenie problemu

Dołącz wersję (`vpnctl --version`), wynik `sudo vpnctl doctor`, `sudo vpnctl audit` i wiersze dziennika z czasu problemu. Zawierają loginy, nazwy urządzeń i adresy, więc przejrzyj je przed wysłaniem. **Nigdy nie wysyłaj** profili `.ovpn`, kodów QR, bazy ani kopii zapasowej.

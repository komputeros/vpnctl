# ADR-001: autoryzacja czterech trybów w jednej instancji OpenVPN

Stan: przyjęte dla prototypu L2, 24.12.2026. Dotyczy wyłącznie laboratorium. Wyniki i wersje są w [STATUS.md](STATUS.md).

## Decyzja

Jedna instancja, jeden port UDP i jedna podsieć obsługują cztery tryby. Rozdzielenie instancji nie jest potrzebne.

```
klient → OpenVPN (vpn-svc): CA, daty, EKU, CRL, tls-crypt-v2
           └ auth-user-pass-verify via-file → vpnctl-auth-helper (vpn-svc, nie decyduje)
               └ gniazdo Unix, SO_PEERCRED → vpnctl-authd (vpn-auth)
                    polityka → CCD → login → hasło (scrypt) → TOTP (PAM)
```

1. `verify-client-cert require` pozostaje bezwarunkowe. `auth-user-pass-optional` powoduje wywołanie kontroli także dla klienta bez danych logowania.
2. `vpnctl-authd` rozpoznaje urządzenie po CN i odcisku SHA-256 certyfikatu, a tryb i oczekiwany login bierze z pliku polityki. Klient nie wybiera trybu ani konta.
3. Wymagane są dokładnie te pola, które przewiduje tryb. Nadmiarowe dane też oznaczają odmowę.
4. Zgoda powstaje w jednym miejscu, po wszystkich kontrolach. Brak pliku, wyjątek, limit czasu i niedziałający demon oznaczają odmowę.
5. Tokeny sesji są włączone (`auth-gen-token … external-auth`). Decyzja użytkownika z 24.12.2026: domyślnie 8 godzin, z możliwością łatwej zmiany. Szczegóły są w części „Ważność tokenu”.

## Dlaczego nie standardowa wtyczka auth-pam

W teście z `auth-user-pass-optional` wtyczka odrzuciła klienta `cert` bez danych. Nie rozróżnia też czterech trybów. Obejście przez wspólne hasło lub `nullok` osłabiałoby kontrolę.

## Brak lub uszkodzenie CRL

Uszkodzoną, pustą, nieczytelną i wygasłą listę odrzuca sam OpenVPN: nowe połączenia nie przechodzą weryfikacji certyfikatu. Gdy pliku **brakuje**, OpenVPN tylko ostrzega i dalej używa listy z pamięci. Dlatego `vpnctl-authd` przed każdą decyzją sprawdza, czy plik istnieje i ma format CRL. `vpnctl audit` zgłasza każdy z tych stanów, a nowy podpis CA odtwarza listę (`vpnctl ca sign` albo eksport i import, zobacz [ADR-002](ADR-002-ca-i-wydania.md)).

## Hasła i TOTP

- Hasła: `hashlib.scrypt` ze standardowej biblioteki Pythona, N=2^15, r=8, p=3, sól 16 B, około 32 MiB na obliczenie. Naraz liczone są najwyżej dwa skróty. Nie potrzeba libpam-pwdfile ani argon2, więc zestaw zależności jest taki sam na Ubuntu i Debianie.
- TOTP: `libpam-google-authenticator` przez osobną usługę PAM `vpnctl-totp`, bez zmian w common-auth. Moduł pilnuje okna 3, braku powtórzeń i limitu 3 prób na 30 s. Demon szereguje próby jednego właściciela, dlatego równoległe użycie kodu przechodzi najwyżej raz.
- Kody ratunkowe są wyłączone: pliki ich nie zawierają, a demon przyjmuje tylko 6 cyfr. Zgubiony telefon wymaga resetu przez administratora.
- Przy złym haśle kod TOTP nie jest zużywany.
- Limit nieudanych prób: 3 na urządzenie i 10 na użytkownika w ciągu 30 s. Stan jest w pamięci, więc restart demona go zeruje. Limit modułu TOTP jest zapisany w pliku.

## Synchronicznie czy z odroczeniem

Skrypt synchroniczny zatrzymuje cały proces OpenVPN. Odroczony (kod 2) tego nie robi, ale przy renegocjacji co 20 s każda odroczona odpowiedź przerywała ruch klienta na około 10 s i token nie był odnawiany. Samo czekanie na miejscu do 0,2 s też nie wystarczyło: cztery jednoczesne logowania hasłem wstrzymywały inną sesję nawet na 1 s. Dlatego demon zapowiada liczenie skrótu hasła (`WAIT`) i helper odracza tylko te przypadki. Pozostałe decyzje zapadają na miejscu. Gdy demon milczy, helper po 0,2 s też przechodzi na odroczenie.

## Renegocjacja

Pomiar z `reneg-sec 20`, `hand-window 10`, `tran-window 10`:

| Wariant | Bez tokenów | `auth-gen-token external-auth` |
|---|---|---|
| cert | Działa, polityka sprawdzana ponownie | Działa, polityka sprawdzana ponownie |
| cert-pass, hasło zapamiętane przez klienta | Działa, ale przerwa około 10 s | Działa bez zauważalnej przerwy |
| TOTP, kod zapamiętany przez klienta | **Rozłączenie**, bo kod jest jednorazowy | Działa bez pytania |
| TOTP, `auth-nocache` | Klient pyta o nowy kod przy każdej renegocjacji. Kod z tego samego 30-sekundowego kroku jest odrzucany | Działa bez pytania |

Domyślny `reneg-sec` to 3600 s, więc bez tokenów użytkownik TOTP podawałby kod co godzinę albo tracił połączenie.

`external-auth` oznacza, że token nie zastępuje polityki: demon jest pytany przy każdej renegocjacji. Token jest powiązany w pamięci demona z urządzeniem, odciskiem certyfikatu, trybem oraz wersją urządzenia i użytkownika. Zmierzono, że blokada urządzenia i zmiana wersji polityki kończą sesję przy najbliższej renegocjacji, a token przeniesiony na inne urządzenie tego samego właściciela jest odrzucany.

## Ważność tokenu

Polecenie `vpnctl settings token-lifetime 8h` albo menu „Ważność tokenu sesji”. Zakres: od 5 minut do 168 godzin, zapis `8h` lub `90m`.

Konfiguracja OpenVPN zawiera tylko stałą górną granicę 168 godzin. Właściwą wartość `vpnctl-authd` czyta z pliku polityki przy każdym użyciu tokenu. Dzięki temu zmiana:

- działa od razu, bez edycji plików OpenVPN, bez restartu i bez rozłączania;
- obejmuje też tokeny wydane wcześniej. Czas liczy się od zalogowania hasłem lub kodem, a nie od zmiany ustawienia;
- przy skróceniu wymaga potwierdzenia, bo starsze sesje poproszą o ponowne logowanie przy najbliższej renegocjacji;
- przy wydłużeniu przedłuża trwające sesje, o ile ich token jeszcze nie został odrzucony.

Koniec ważności jest sprawdzany przy renegocjacji i ponownym połączeniu. Przy domyślnym `reneg-sec 3600` sesja może więc trwać do godziny dłużej niż ustawiony czas. Kto musi odebrać dostęp natychmiast, używa `device disable` lub `user disable`.

Tryb `cert` nie podlega temu limitowi, bo nie ma składnika do ponownego podania. Polityka i tak jest sprawdzana przy każdej renegocjacji.

OpenVPN ma też własny limit: token nieodnawiany dłużej niż dwukrotność `reneg-sec` wygasa. Po około 2 godzinach uśpienia urządzenie prosi więc o ponowne logowanie niezależnie od ustawienia. To wynika z dokumentacji OpenVPN, nie z naszego pomiaru.

Zmierzono w laboratorium na trzech systemach (`make lab-token`, renegocjacja co 60 s):

- Skrócenie z 8 h do 5 min nie rozłączyło nikogo. Token został odrzucony przy pierwszej renegocjacji po 5 minutach od logowania.
- Wydłużenie z 5 min do 1 h zadziałało na token wydany wcześniej.
- Po 75 s bez sieci klient wrócił sam, z tym samym adresem i bez pytania o kod.
- Po restarcie OpenVPN token był odrzucany i trzeba było podać pełne dane.
- Tryb `cert` działał bez przerwy mimo upływu ustawionego czasu.

## Ograniczenia i dalsze sprawdzenia

- Ważny token pozwala temu samemu urządzeniu połączyć się ponownie bez hasła i TOTP do końca ważności tokenu. To wygoda po uśpieniu, ale też decyzja dotycząca bezpieczeństwa.
- Sama polityka działa dopiero przy renegocjacji, domyślnie do godziny. Dlatego `vpnctl` po blokadzie, resecie hasła lub TOTP i zmianie metody od razu rozłącza sesje przez management (A09).
- Restart demona lub OpenVPN unieważnia tokeny. Klienci z hasłem lub TOTP muszą zalogować się ponownie przy następnej renegocjacji.
- Zmiana hasła lub sekretu zwiększa odpowiednią wersję w polityce użytkownika, więc tokeny sprzed zmiany przestają działać. Zmiana hasła nie dotyczy urządzeń, które go nie używają.
- Helper uruchamia Pythona przy każdym logowaniu, więc działa w procesie OpenVPN krótko blokująco. Duża liczba jednoczesnych logowań wymaga osobnego pomiaru.
- Standardowy klient Linux sam zatrzymuje pusty login. Odmowę serwera dla tego przypadku potwierdza tylko test jednostkowy.
- Nie testowano OpenVPN Connect. Jego obsługa static-challenge, tokenów i nadmiarowych danych w trybie `cert` jest niepotwierdzona.
- Bez modułu jądra DCO w kontenerze pomiary dotyczą zwykłego trybu przestrzeni użytkownika.

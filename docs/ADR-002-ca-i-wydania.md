# ADR-002: miejsce CA, TOTP dla osób zdalnych, alarmy i aktualizacje

Stan: przyjęte 25.12.2026. Decyzje użytkownika z 24.12.2026: CA na osobnej maszynie jest zalecana, ale CA na serwerze VPN też ma być wspierana; po wymianie klucza stary profil przestaje działać od razu; TOTP mają też pracownicy zdalni, a QR i sekret administrator dostarcza sam.

## Dwa warianty CA

Wybór pada przy instalacji (`--ca separate` albo `--ca local`), bez wartości domyślnej. Zapisuje go `ca.mode`, pokazują go `vpnctl doctor`, `vpnctl ca status` i `vpnctl settings show`. Gdy ustawienie nie zgadza się z obecnością klucza na serwerze, `audit` i `doctor` zgłaszają błąd. Nic nie przełącza się samo.

| | Osobna maszyna (`separate`) | Ten sam serwer (`local`) |
|---|---|---|
| Klucz CA | Nigdy nie trafia na serwer | Na serwerze, tylko dla roota |
| Hasło klucza | Zawsze | Zawsze, podawane przy podpisie |
| Przejęcie roota na serwerze | Nie daje klucza CA. Napastnik może podsunąć żądanie, które ktoś musi zatwierdzić | Daje zaszyfrowany plik klucza, a przy najbliższym podpisie także hasło |
| Dodanie urządzenia | Eksport, podpis, import | Jedno polecenie i hasło CA |
| Odebranie dostępu | Od razu | Od razu |

W obu wariantach przejęty root może sam zmienić zasady logowania na tym serwerze. Osobna CA chroni przed wystawianiem certyfikatów, które przeżyją odbudowę serwera.

**Wspólny kod.** Żądanie to plik JSON z CSR, nazwami i numerami unieważnionych certyfikatów. Odpowiedź to certyfikaty i CRL. Podpisuje ten sam moduł `ca.py`, a import robi te same kontrole. W wariancie lokalnym nikt nie przenosi plików i to jedyna różnica. Easy-RSA nie jest już potrzebna: nie numerowała CRL, a przerwany podpis psuł jej bazę.

**CA nie ufa żądaniu.** Sprawdza podpis CSR, dokładny CN, typ klucza, rodzaj certyfikatu i ważność. Certyfikat serwera wymaga `--allow-server`. Osoba przy CA widzi listę i potwierdza ją hasłem. Rozszerzenia certyfikatu ustala CA, te z CSR są pomijane.

**Serwer nie ufa odpowiedzi.** Pierwszy import wymaga porównania odcisku CA. Potem sprawdzany jest łańcuch, przeznaczenie, CN, terminy, zgodność z zamówionym kluczem oraz to, czy CRL nie jest starsza ani uboższa od obecnej. Zmiany zaczynają się po wszystkich kontrolach. Przerwany import wystarczy powtórzyć.

**Gdy CA jest niedostępna.** `device remove`, `user remove`, blokady i `rekey --lost` odbierają dostęp od razu, bo decyduje polityka w `vpnctl-authd`, a nie CRL. Unieważnienie czeka jako `revocation-pending`. Klucz nowego urządzenia czeka u roota i znika po wydaniu profilu.

**Zwykły `rekey` i `renew`.** Stary certyfikat traci ważność w chwili importu nowego, a w wariancie lokalnym od razu. `renew` zachowuje klucz, więc użytkownik podmienia tylko blok `<cert>`.

## Ważność CRL

Automatyczne odświeżanie CRL wymagałoby hasła CA na dysku obok klucza, czyli unieważniałoby sens hasła. Dlatego **nie ma automatycznego podpisywania** w żadnym wariancie. CRL jest ważna 180 dni i powstaje przy każdym podpisie. Zalecenie: nowa co najmniej raz na 3 miesiące. Alarm pojawia się 30 dni przed końcem, a krytyczny 7 dni przed.

Kompromis: długa ważność oznacza, że ktoś, kto podmieni CRL na starszą, zyskałby więcej czasu. Nie daje mu to dostępu, bo usunięte urządzenia odrzuca też polityka. Krótsza ważność groziłaby odcięciem wszystkich, gdy nikt nie podpisze listy na czas. Po upływie terminu serwer odrzuca nowe połączenia i nie przechodzi w słabszy tryb.

## TOTP dla osób zdalnych

`--totp-file` przy `add` i `--file` przy `mfa enroll` lub `mfa reset` zapisują QR (`png`, `svg`) albo klucz (`txt`) w prywatnym katalogu eksportu, osobno od profilu. Plik ma prawa 600 i znika po 30 minutach. Sekret czeka w katalogu, którego `vpnctl-authd` nie czyta, więc logowanie jest odrzucane, aż administrator poda poprawny kod od użytkownika (`vpnctl mfa confirm`). Przyjmowany jest kod sprzed najwyżej około 2 minut. Niepotwierdzony sekret wygasa po 7 dniach. Dziennik zapisuje fakt eksportu, bez sekretu.

## Alarmy

Co 15 minut `vpnctl monitor` zapisuje `/run/vpnctl-monitor/status.json` i przy problemie kończy usługę błędem, więc widać ją w `systemctl --failed`. Te same ostrzeżenia pokazuje każde polecenie `vpnctl` na terminalu, także wtedy, gdy sama kontrola przestała działać. Katalog jest inny niż w planie (`/run/vpnctl/monitor`), bo `/run/vpnctl` jest zamknięty dla wszystkich poza rootem.

## Wydania

- Paczkę podpisuje klucz Ed25519 z hasłem, trzymany poza repozytorium. Serwer dostaje klucz publiczny przy instalacji.
- Aktualizację wykonuje zainstalowany, już zaufany instalator. Najpierw podpis, potem rozpakowanie. Starsza wersja jest odrzucana.
- Migracja bazy jest najpierw próbowana na kopii. Gdy nowa wersja nie przejdzie `doctor`, program wraca sam.
- **Wycofanie zmienia tylko program, nigdy dane.** Starsza baza mogłaby przywrócić odebrany dostęp. Jeśli poprzednia wersja nie zna nowego formatu bazy, wycofanie odmawia.
- Wersja 0.3.0 nie ma aktualizacji do 0.4.0. Miała klucz CA bez hasła, więc produkcja i tak wymaga nowej CA.

## Przejście z CA lokalnej na osobną

Klucz, który był na serwerze, uznaje się za odsłonięty. Dlatego przejście to nowa CA i nowe profile dla wszystkich, przy zachowaniu adresów. Kroki są w [instrukcji](WDROZENIE.md).

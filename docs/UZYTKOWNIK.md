# Jak połączyć się z firmowym VPN

Instrukcja dla pracownika. Administrator może ją przesłać w całości.

> **Dla administratora:** kroki w aplikacji OpenVPN Connect pochodzą z [oficjalnej dokumentacji](https://openvpn.net/connect-docs/). Nie sprawdzaliśmy tej aplikacji z vpnctl. Testowany był tylko klient OpenVPN na Linuksie. Zanim roześlesz instrukcję, połącz się po jednym razie z każdego systemu, szczególnie przy metodzie z hasłem i kodem: dokumentacja OpenVPN Connect nie potwierdza osobnego pola na kod w takim profilu. Usuń tę ramkę przed wysłaniem.

## Co dostaniesz

| Rzecz | Po co |
|---|---|
| Plik profilu, np. `anna-laptop.ovpn` | Twój klucz do VPN. Osobny dla każdego urządzenia |
| Login, np. `anna` | Wpisujesz przy łączeniu |
| Hasło VPN | Ustalasz z administratorem. To nie jest hasło do poczty ani komputera |
| Kod QR | Skanujesz go raz, w aplikacji z kodami |

Administrator powie Ci, które z nich dotyczą Ciebie. Każdą rzecz dostaniesz inną drogą i to jest celowe.

**Nikomu nie przekazuj** profilu, hasła ani kodu QR. Nie używaj jednego profilu na dwóch urządzeniach.

## 1. Aplikacja z kodami

Tylko jeśli dostałeś kod QR lub masz go zeskanować u administratora.

1. Zainstaluj na telefonie aplikację uwierzytelniającą, np. Google Authenticator albo Microsoft Authenticator.
2. Dodaj konto i zeskanuj kod QR.
3. Aplikacja pokazuje 6 cyfr, które zmieniają się co 30 sekund.
4. Jeśli kod QR przyszedł w pliku, zadzwoń do administratora i podaj mu aktualne 6 cyfr. Dopiero wtedy logowanie zacznie działać.
5. Usuń plik z kodem QR.

## 2. OpenVPN Connect

Pobieraj aplikację tylko stąd:

| System | Skąd |
|---|---|
| Windows | [openvpn.net/client](https://openvpn.net/client/) albo Microsoft Store |
| macOS | [openvpn.net/client](https://openvpn.net/client/) |
| Android | Google Play, „OpenVPN Connect” |
| iPhone, iPad | App Store, „OpenVPN Connect” |

### Import profilu

**Windows i macOS**

1. Zapisz plik `.ovpn` na komputerze i otwórz OpenVPN Connect.
2. Przeciągnij plik na okno aplikacji albo wybierz Menu, **My Profiles**, znak plus i **Upload File**.
3. Potwierdź przyciskiem **OK**.

**Android, iPhone i iPad**

1. Zapisz plik `.ovpn` w telefonie albo w miejscu, które wskazał administrator.
2. Otwórz OpenVPN Connect. Przy pierwszym uruchomieniu zobaczysz ekran **Import Profile**. Później: Menu, **My Profiles**, znak plus.
3. Wybierz plik i potwierdź.

Po imporcie usuń plik `.ovpn` z pobranych i z wiadomości. Nazwy przycisków mogą się nieco różnić w zależności od wersji.

### Łączenie

1. Wybierz profil i **Connect**.
2. Przy pierwszym razie zgódź się, żeby aplikacja utworzyła połączenie VPN.
3. Podaj to, o co pyta aplikacja:

| Masz ustalone | Wpisz |
|---|---|
| Hasło i kod | Login, hasło, a potem 6 cyfr w polu „Kod TOTP” |
| Tylko hasło | Login i hasło |
| Tylko kod | Login, a w polu hasła 6 cyfr |
| Nic z tych rzeczy | Aplikacja połączy się bez pytania |

Połączenie wyłącza ten sam przełącznik przy profilu.

## Linux

W katalogu z profilem. Pojawi się prośba o hasło do komputera, a potem o dane VPN:

```bash
sudo apt install -y openvpn
chmod 600 anna-laptop.ovpn
sudo openvpn --config anna-laptop.ovpn
```

Działa, gdy zobaczysz `Initialization Sequence Completed`. Okno zostaw otwarte. Ctrl+C rozłącza.

## Dobrze wiedzieć

- Zwykle przez 8 godzin od zalogowania aplikacja nie pyta ponownie, także po uśpieniu komputera. Administrator może ustawić inny czas.
- W zależności od ustawień przez VPN idzie cały Twój internet albo tylko ruch do firmy. Zapytaj administratora, jeśli to dla Ciebie ważne.
- Po rozłączeniu VPN internet działa jak zwykle, bez ochrony VPN.

## Gdy coś nie działa

| Co widzisz | Co zrobić |
|---|---|
| Odmowa logowania, np. `AUTH_FAILED` | Sprawdź login (małe litery) i hasło. Poczekaj na nowy kod. Każdego kodu można użyć tylko raz |
| Kod ciągle jest odrzucany | Włącz w telefonie automatyczne ustawianie czasu |
| Odmowa po kilku próbach, mimo dobrych danych | Odczekaj minutę |
| Aplikacja próbuje się połączyć i nic | Sprawdź, czy działa internet. Spróbuj z innej sieci, np. z telefonu. Niektóre hotele blokują VPN |
| Połączono, ale firmowy adres nie działa | Rozłącz i połącz ponownie. Jeśli nie pomoże, zadzwoń |
| Nagle pyta o hasło | To normalne po kilku godzinach. Zaloguj się ponownie |
| Aplikacja rozłącza się co chwilę | Sprawdź, czy ten sam profil nie działa na innym urządzeniu |

Jeśli dzwonisz do administratora, podaj nazwę profilu, godzinę i treść komunikatu. **Nie podawaj hasła.** O aktualny kod administrator może poprosić tylko przy włączaniu nowego telefonu.

## Zadzwoń od razu

- gdy zgubisz albo ktoś ukradnie Ci laptop lub telefon,
- gdy ktoś mógł zobaczyć Twoje hasło albo dostać profil,
- przed zmianą telefonu, bo kody nie przenoszą się same.

Administrator odbierze dostęp zgubionemu urządzeniu i przygotuje nowy profil.

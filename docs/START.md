# Start

Dwie decyzje w dwie minuty, a potem jedna instrukcja od początku do końca.

## 1. Z jakiego konta pracować?

**Ze swojego zwykłego konta z `sudo`.** To konto administratora, które masz po instalacji systemu. Nie zakładasz żadnego nowego i nie pracujesz jako root.

- Polecenie zaczyna się od `sudo`: wpisujesz je tak, jak jest.
- Polecenie jest bez `sudo`: też wpisujesz je tak, jak jest. Nie dodawaj `sudo`.

**A konto dla aplikacji?** Instalator sam zakłada dwa na serwerze VPN:

- `vpn-svc`: na nim działa OpenVPN.
- `vpn-auth`: na nim działa sprawdzanie haseł i kodów.

Nikt się na nie nie loguje i niczego z nimi nie robisz. Są osobne po to, żeby błąd w jednej części nie otwierał dostępu do reszty.

**A pracownicy?** Nie mają kont na serwerze. Istnieją tylko w `vpnctl`.

## 2. Gdzie ma być CA?

CA to „drukarka przepustek” do VPN. Kto ma jej klucz i hasło, może wpuścić każdego.

### 👉 [Wszystko na jednym serwerze](START-JEDEN-SERWER.md)

- Prościej: nową osobę dodajesz jednym poleceniem.
- Gdy ktoś włamie się na serwer, trzeba wymienić przepustki wszystkim.
- Dobre na próbę i małą firmę.

### 👉 [CA na osobnym komputerze](START-OSOBNA-CA.md)

- Bezpieczniej: włamanie na serwer nie daje dostępu do drukarki.
- Każdą nową osobę zatwierdzasz na drugim komputerze.
- Dobre na stałe, gdy zależy Ci na bezpieczeństwie.

Zdecyduj teraz. Późniejsza zmiana to nowe pliki dla wszystkich.

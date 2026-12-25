# vpnctl

Prosty sposób na własny VPN w firmie. Dodajesz ludzi, decydujesz, co widzą, i jednym poleceniem odbierasz dostęp. Pod spodem działa zwykły OpenVPN.

## Zacznij tutaj

### 👉 [Start](docs/START.md)

Wybierasz wariant i dostajesz jedną instrukcję, od czystego serwera do pierwszej osoby w VPN. Resztę czytaj dopiero, gdy będzie potrzebna.

## Na co dzień

Otwórz menu na serwerze:

```bash
sudo vpnctl menu
```

Albo wpisz polecenie:

```bash
# kto ma dostęp
sudo vpnctl list

# kto jest teraz połączony
sudo vpnctl sessions

# zgubiony laptop
sudo vpnctl rekey anna-laptop --lost

# pracownik odszedł
sudo vpnctl user remove anna
```

## Szukasz czegoś konkretnego?

- **Jak zrobić…** [Przykłady](docs/PRZYKLADY.md)
- **Coś nie działa:** [Rozwiązywanie problemów](docs/PROBLEMY.md)
- **Instrukcja dla pracownika:** [Jak się połączyć](docs/UZYTKOWNIK.md)
- **Kopie, aktualizacje, SSH, alarmy:** [Po instalacji](docs/WDROZENIE.md)
- **Ustawienia OpenVPN i NAT na serwerze:** [Co jest włączone i dlaczego](docs/USTAWIENIA-SERWERA.md)
- **Pliki, konta i usługi:** [Co i gdzie powstaje](docs/PLIKI.md)
- **Wszystkie polecenia:** [Spis](docs/POLECENIA.md)
- **Jak to działa w środku:** [Architektura](docs/ARCHITEKTURA.md)
- **Próba bez serwera, na jednym komputerze:** [Laboratorium](docs/SRODOWISKO.md#laboratorium-lxd)
- **Dla programisty:** [Rozwój i testy](docs/ROZWOJ.md), [stan prac](docs/STATUS.md)

## Czy to gotowe?

Do prób i małego pilotażu tak. Wersja 0.6.1 przeszła testy na Ubuntu 24.04, Ubuntu 26.04 i Debianie 13, ale tylko w kontenerach. Aplikacji OpenVPN Connect i pracy na prawdziwym serwerze jeszcze nie sprawdziliśmy.

## Licencja

[MIT](LICENSE): możesz używać, zmieniać i rozpowszechniać program, także komercyjnie. Zachowaj informację o licencji. Program jest bez gwarancji.

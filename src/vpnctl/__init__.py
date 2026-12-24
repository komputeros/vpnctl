"""vpnctl: zarządzanie klientami OpenVPN Community Edition."""
__version__ = "0.2.0"


class VpnctlError(Exception):
    """Błąd dla administratora. Kody: 2 dane wejściowe, 3 konflikt, 4 brak praw lub zależności,
    5 błąd wykonania, 6 stan wymagający dokończenia."""

    def __init__(self, message, code=5, **data):
        super().__init__(message)
        self.code, self.data = code, data

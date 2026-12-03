"""Leitura do Mark of the Web (MOTW).

Quando um navegador baixa um arquivo, o Windows guarda a origem dele num
"fluxo alternativo" (Alternate Data Stream) chamado Zone.Identifier. Ele fica
escondido junto do arquivo e é um texto assim:

    [ZoneTransfer]
    ZoneId=3
    ReferrerUrl=https://exemplo.com/
    HostUrl=https://cdn.exemplo.com/setup.exe
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

ZONE_NAMES = {
    0: "computador local",
    1: "intranet",
    2: "sites confiáveis",
    3: "internet",
    4: "sites restritos",
}


@dataclass
class MarkOfTheWeb:
    zone_id: int | None
    host_url: str | None = None
    referrer_url: str | None = None

    @property
    def zone_name(self) -> str:
        return ZONE_NAMES.get(self.zone_id, "zona desconhecida")

    @property
    def source(self) -> str | None:
        """Domínio de origem. Não usamos a URL inteira porque ela pode
        conter tokens de acesso."""
        for url in (self.host_url, self.referrer_url):
            try:
                host = urlsplit(url or "").hostname
            except ValueError:  # URL malformada
                continue
            if host:
                return host
        return None


def parse_zone_identifier(text: str) -> MarkOfTheWeb:
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip().lower()] = value.strip()

    try:
        zone_id = int(values.get("zoneid", ""))
    except ValueError:
        zone_id = None
    return MarkOfTheWeb(zone_id, values.get("hosturl"), values.get("referrerurl"))


def read_motw(path: str) -> MarkOfTheWeb | None:
    """Lê o MOTW do arquivo, ou None se ele não tiver um."""
    try:
        # No NTFS, "arquivo:nome" abre o fluxo alternativo chamado "nome"
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as f:
            return parse_zone_identifier(f.read())
    except OSError:
        return None

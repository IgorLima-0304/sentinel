"""Consulta de reputação de hashes na API v3 do VirusTotal.

Só consultamos o HASH — nunca enviamos o arquivo. Enviar um arquivo o
torna acessível a pesquisadores/parceiros do VirusTotal, o que vazaria
documentos pessoais.

Limites da API pública (gratuita): 4 req/min, 500 req/dia. Por isso:
- respeitamos um intervalo mínimo entre requisições;
- guardamos as respostas num cache SQLite local.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import requests
from dotenv import load_dotenv

API_URL = "https://www.virustotal.com/api/v3/files/{}"
GUI_URL = "https://www.virustotal.com/gui/file/{}"

MIN_INTERVAL_S = 15.0           # 4 req/min => 1 a cada 15s
CACHE_TTL_S = 24 * 60 * 60      # resultados valem por 24h
REQUEST_TIMEOUT_S = 15

# Com ~70 engines, 1 ou 2 detecções costumam ser falso positivo (heurística
# agressiva de algum antivírus pequeno). A partir de 3 tratamos como malicioso.
MALICIOUS_THRESHOLD = 3


class VirusTotalError(Exception):
    """Erro ao falar com o VirusTotal (chave inválida, limite, rede...)."""


@dataclass
class VTResult:
    sha256: str
    found: bool                     # False = o VT nunca viu esse arquivo
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    name: str | None = None         # nome mais comum com que o arquivo foi visto
    threat_label: str | None = None  # ex.: "trojan.emotet/..."
    from_cache: bool = False

    @property
    def total(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected

    @property
    def url(self) -> str:
        return GUI_URL.format(self.sha256)

    @property
    def verdict(self) -> str:
        """MALICIOSO, SUSPEITO, LIMPO ou DESCONHECIDO."""
        if not self.found:
            return "DESCONHECIDO"
        if self.malicious >= MALICIOUS_THRESHOLD:
            return "MALICIOSO"
        if self.malicious or self.suspicious:
            return "SUSPEITO"
        return "LIMPO"


def _default_cache_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "Sentinel" / "vt_cache.db"


class VirusTotalClient:
    def __init__(self, api_key: str, cache_path: Path | None = None) -> None:
        if not api_key:
            raise VirusTotalError(
                "VT_API_KEY não configurada. Copie .env.example para .env e "
                "coloque sua chave."
            )
        self._session = requests.Session()
        self._session.headers["x-apikey"] = api_key
        self._last_request = 0.0

        path = cache_path or _default_cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS vt_cache ("
            " sha256 TEXT PRIMARY KEY,"
            " result TEXT NOT NULL,"
            " fetched_at REAL NOT NULL)"
        )

    @classmethod
    def from_env(cls) -> "VirusTotalClient":
        load_dotenv()
        return cls(os.environ.get("VT_API_KEY", "").strip())

    # ------------------------------------------------------------------ cache

    def _cache_get(self, sha256: str) -> VTResult | None:
        row = self._db.execute(
            "SELECT result, fetched_at FROM vt_cache WHERE sha256 = ?", (sha256,)
        ).fetchone()
        if row is None or time.time() - row[1] > CACHE_TTL_S:
            return None
        return VTResult(**json.loads(row[0]), from_cache=True)

    def _cache_put(self, result: VTResult) -> None:
        data = asdict(result)
        data.pop("from_cache")
        self._db.execute(
            "INSERT OR REPLACE INTO vt_cache VALUES (?, ?, ?)",
            (result.sha256, json.dumps(data), time.time()),
        )
        self._db.commit()

    # ------------------------------------------------------------------- API

    def _wait_rate_limit(self) -> None:
        elapsed = time.monotonic() - self._last_request
        if elapsed < MIN_INTERVAL_S:
            time.sleep(MIN_INTERVAL_S - elapsed)
        self._last_request = time.monotonic()

    def lookup(self, sha256: str) -> VTResult:
        sha256 = sha256.strip().lower()
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError(f"hash SHA-256 inválido: {sha256!r}")

        cached = self._cache_get(sha256)
        if cached:
            return cached

        self._wait_rate_limit()
        try:
            resp = self._session.get(API_URL.format(sha256), timeout=REQUEST_TIMEOUT_S)
        except requests.RequestException as e:
            raise VirusTotalError(f"falha de rede: {e}") from e

        if resp.status_code == 404:
            result = VTResult(sha256=sha256, found=False)
        elif resp.status_code == 401:
            raise VirusTotalError("chave da API inválida (401)")
        elif resp.status_code == 429:
            raise VirusTotalError("limite de requisições atingido (429), tente mais tarde")
        elif resp.ok:
            result = parse_file_report(sha256, resp.json())
        else:
            raise VirusTotalError(f"resposta inesperada: HTTP {resp.status_code}")

        self._cache_put(result)
        return result


def parse_file_report(sha256: str, payload: dict) -> VTResult:
    """Extrai o que interessa do JSON de /api/v3/files/{hash}."""
    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    threat = attrs.get("popular_threat_classification") or {}
    return VTResult(
        sha256=sha256,
        found=True,
        malicious=stats.get("malicious", 0),
        suspicious=stats.get("suspicious", 0),
        harmless=stats.get("harmless", 0),
        undetected=stats.get("undetected", 0),
        name=attrs.get("meaningful_name"),
        threat_label=threat.get("suggested_threat_label"),
    )

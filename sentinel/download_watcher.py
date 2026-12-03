"""Monitora a pasta Downloads e analisa cada arquivo novo.

Fluxo:
    watchdog (thread do observer)  ──evento──▶  fila  ──▶  worker (thread)
                                                          ├─ espera o download terminar
                                                          ├─ SHA-256 + assinatura
                                                          └─ VirusTotal (pode esperar o rate limit)

A fila desacopla as duas coisas: o observer nunca trava esperando o
VirusTotal, e downloads em sequência ficam enfileirados em vez de perdidos.
"""

from __future__ import annotations

import os
import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel.masquerade import find_masquerading
from sentinel.motw import MarkOfTheWeb, read_motw
from sentinel.process_monitor import sha256_file
from sentinel.signature import SignatureStatus, check_signature
from sentinel.virustotal import VirusTotalClient, VirusTotalError, VTResult

# Extensões que navegadores usam enquanto o download ainda está em andamento.
# Quando termina, o arquivo é RENOMEADO para o nome final (evento "moved").
TEMP_SUFFIXES = {".crdownload", ".part", ".partial", ".download", ".tmp", ".opdownload"}

STABLE_CHECKS = 3          # quantas leituras seguidas com o mesmo tamanho
STABLE_INTERVAL_S = 0.5
STABLE_TIMEOUT_S = 120     # desiste se o arquivo não estabilizar
DEDUP_WINDOW_S = 5         # ignora eventos repetidos do mesmo arquivo


def default_downloads_dir() -> Path:
    return Path.home() / "Downloads"


def is_temp_download(path: str) -> bool:
    return Path(path).suffix.lower() in TEMP_SUFFIXES


def is_pe_executable(path: str) -> bool:
    """Executáveis Windows (.exe, .dll, .scr...) começam com os bytes 'MZ'."""
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"
    except OSError:
        return False


def wait_until_stable(path: str) -> bool:
    """Espera o arquivo parar de crescer e ficar legível.

    Mesmo depois do rename final, o navegador/antivírus pode estar com o
    arquivo aberto por alguns instantes.
    """
    deadline = time.monotonic() + STABLE_TIMEOUT_S
    last_size = -1
    stable = 0
    while time.monotonic() < deadline:
        try:
            size = os.path.getsize(path)
            with open(path, "rb"):
                pass
        except OSError:
            # Sumiu (ex.: Defender colocou em quarentena) ou está travado
            if not os.path.exists(path):
                return False
            stable = 0
        else:
            stable = stable + 1 if size == last_size else 0
            last_size = size
            if stable >= STABLE_CHECKS:
                return True
        time.sleep(STABLE_INTERVAL_S)
    return False


@dataclass
class DownloadReport:
    path: str
    size: int
    sha256: str | None
    is_executable: bool
    signature: SignatureStatus | None   # None = não é executável
    vt: VTResult | None
    vt_error: str | None = None
    motw: MarkOfTheWeb | None = None    # None = sem Mark of the Web
    name_warnings: list[str] = field(default_factory=list)


def analyze_file(path: str, vt_client: VirusTotalClient | None) -> DownloadReport:
    sha256 = sha256_file(path)
    is_exe = is_pe_executable(path)
    signature = check_signature(path) if is_exe else None

    vt = None
    vt_error = None
    if vt_client and sha256:
        try:
            vt = vt_client.lookup(sha256)
        except VirusTotalError as e:
            vt_error = str(e)

    return DownloadReport(
        path=path,
        size=os.path.getsize(path) if os.path.exists(path) else 0,
        sha256=sha256,
        is_executable=is_exe,
        signature=signature,
        vt=vt,
        vt_error=vt_error,
        motw=read_motw(path),
        name_warnings=find_masquerading(path, is_exe),
    )


class _Handler(FileSystemEventHandler):
    def __init__(self, q: queue.Queue[str]) -> None:
        self._q = q

    def _submit(self, path: str) -> None:
        if not is_temp_download(path):
            self._q.put(path)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._submit(str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        # Ex.: "setup.exe.crdownload" -> "setup.exe" quando o download termina
        if not event.is_directory:
            self._submit(str(event.dest_path))


class DownloadWatcher:
    def __init__(
        self,
        folder: Path,
        on_report: Callable[[DownloadReport], None],
        on_skip: Callable[[str, str], None] | None = None,
        use_vt: bool = True,
    ) -> None:
        self.folder = folder
        self._on_report = on_report
        self._on_skip = on_skip or (lambda path, reason: None)
        self._use_vt = use_vt
        self._queue: queue.Queue[str] = queue.Queue()
        self._observer = Observer()
        self._stop = threading.Event()
        self._recent: dict[str, float] = {}
        self._worker = threading.Thread(target=self._run_worker, daemon=True)

    def start(self) -> None:
        self._observer.schedule(_Handler(self._queue), str(self.folder), recursive=False)
        self._observer.start()
        self._worker.start()

    def stop(self) -> None:
        self._stop.set()
        self._observer.stop()
        self._observer.join()
        self._queue.put("")  # acorda o worker
        self._worker.join(timeout=5)

    def _is_duplicate(self, path: str) -> bool:
        now = time.monotonic()
        key = os.path.normcase(path)
        last = self._recent.get(key)
        self._recent[key] = now
        return last is not None and now - last < DEDUP_WINDOW_S

    def _run_worker(self) -> None:
        # O cliente usa SQLite, que só pode ser usado na thread que o criou,
        # por isso ele nasce aqui dentro e não no __init__.
        vt_client = None
        if self._use_vt:
            try:
                vt_client = VirusTotalClient.from_env()
            except VirusTotalError:
                pass  # sem chave: segue sem VT (a CLI já avisou o usuário)

        while not self._stop.is_set():
            path = self._queue.get()
            if not path or self._is_duplicate(path):
                continue
            if not wait_until_stable(path):
                self._on_skip(path, "arquivo sumiu ou não terminou de baixar")
                continue
            try:
                report = analyze_file(path, vt_client)
            except OSError as e:
                self._on_skip(path, str(e))
                continue
            self._on_report(report)

"""Ponto de entrada: python -m sentinel [comando]"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from sentinel.download_watcher import DownloadReport, DownloadWatcher, default_downloads_dir
from sentinel.masquerade import reveal_bidi
from sentinel.process_monitor import collect_processes, sha256_file
from sentinel.signature import SignatureStatus
from sentinel.virustotal import VirusTotalClient, VirusTotalError

SIGNATURE_STYLE = {
    SignatureStatus.SIGNED: "green",
    SignatureStatus.UNSIGNED: "yellow",
    SignatureStatus.INVALID: "bold magenta",
    SignatureStatus.UNKNOWN: "dim",
}

VERDICT_STYLE = {
    "MALICIOSO": "bold red",
    "SUSPEITO": "yellow",
    "LIMPO": "green",
    "DESCONHECIDO": "cyan",
}

console = Console()


def _safe(text: str) -> str:
    """Prepara texto não confiável (ex.: nome de arquivo) para exibição.

    Sem isso, o rich trataria colchetes como formatação ('fatura[red].exe'
    viraria 'fatura.exe') e caracteres invisíveis inverteriam o nome.
    """
    return escape(reveal_bidi(text))


def _print_download_report(r: DownloadReport) -> None:
    name = _safe(os.path.basename(r.path))
    if r.vt and r.vt.found:
        verdict = r.vt.verdict
        detail = f"{r.vt.malicious}/{r.vt.total} engines"
    elif r.vt:
        verdict = "DESCONHECIDO"
        detail = "VirusTotal nunca viu esse arquivo"
    else:
        verdict = None
        detail = _safe(r.vt_error or "sem consulta ao VirusTotal")

    ts = time.strftime("%H:%M:%S")
    head = f"[dim]{ts}[/] [bold]{name}[/] ({r.size / 1024:.1f} KB)"
    if verdict:
        head += f"  [{VERDICT_STYLE[verdict]}]{verdict}[/]"
    console.print(head)
    for warning in r.name_warnings:
        console.print(f"    [bold red]ALERTA: {_safe(warning)}[/]")
    console.print(f"    SHA-256: {r.sha256 or '-'}")
    if r.signature:
        style = SIGNATURE_STYLE[r.signature]
        console.print(f"    Executável · assinatura: [{style}]{r.signature.value}[/]")
    if r.motw:
        source = _safe(r.motw.source or "site não informado")
        console.print(f"    Origem: {source} ({r.motw.zone_name})")
    elif r.is_executable:
        # Pode ser só uma cópia local, mas também evasão (T1553.005)
        console.print("    [yellow]Executável sem Mark of the Web: origem desconhecida (T1553.005)[/]")
    console.print(f"    {detail}")
    if r.vt and r.vt.threat_label:
        console.print(f"    Classificação: [red]{_safe(r.vt.threat_label)}[/]")
    if r.vt and r.vt.found and verdict != "LIMPO":
        console.print(f"    {r.vt.url}")


def cmd_watch(args: argparse.Namespace) -> None:
    folder = Path(args.path) if args.path else default_downloads_dir()
    if not folder.is_dir():
        sys.exit(f"Pasta não encontrada: {folder}")

    use_vt = not args.no_vt
    if use_vt:
        try:
            VirusTotalClient.from_env()
        except VirusTotalError as e:
            console.print(f"[yellow]Aviso: {e} Continuando sem VirusTotal.[/]")
            use_vt = False

    watcher = DownloadWatcher(
        folder,
        on_report=_print_download_report,
        on_skip=lambda p, why: console.print(f"[dim]Ignorado {_safe(os.path.basename(p))}: {_safe(why)}[/]"),
        use_vt=use_vt,
    )
    watcher.start()
    console.print(f"Monitorando [bold]{_safe(str(folder))}[/] — Ctrl+C para sair\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        console.print("\nEncerrando...")
    finally:
        watcher.stop()


def cmd_processes(args: argparse.Namespace) -> None:
    with console.status("Analisando processos..."):
        processes = collect_processes()

    if args.suspicious_only:
        processes = [p for p in processes if p.suspicious]

    table = Table(title="Processos em execução", show_lines=False)
    table.add_column("PID", justify="right")
    table.add_column("Nome")
    table.add_column("Usuário")
    table.add_column("Assinatura")
    table.add_column("SHA-256", no_wrap=True)
    table.add_column("Path", overflow="fold")

    for p in processes:
        sha = p.sha256 or "-"
        if not args.full_hash and p.sha256:
            sha = p.sha256[:16] + "…"
        sig_style = SIGNATURE_STYLE[p.signature]
        table.add_row(
            str(p.pid),
            _safe(p.name),
            p.username or "-",
            f"[{sig_style}]{p.signature.value}[/]",
            sha,
            _safe(p.exe or "-"),
            style="bold red" if p.suspicious else None,
        )

    console.print(table)

    n_susp = sum(p.suspicious for p in processes)
    n_unsigned = sum(p.signature is SignatureStatus.UNSIGNED for p in processes)
    console.print(
        f"\n{len(processes)} processos · "
        f"[bold red]{n_susp} em local suspeito[/] · "
        f"[yellow]{n_unsigned} não assinados[/]"
    )


def cmd_vt(args: argparse.Namespace) -> None:
    target: str = args.target
    if os.path.isfile(target):
        sha256 = sha256_file(target)
        if sha256 is None:
            sys.exit(f"Não consegui ler o arquivo: {target}")
        console.print(f"Arquivo: {_safe(target)}\nSHA-256: {sha256}")
    else:
        sha256 = target

    try:
        client = VirusTotalClient.from_env()
        with console.status("Consultando VirusTotal..."):
            r = client.lookup(sha256)
    except (VirusTotalError, ValueError) as e:
        sys.exit(f"Erro: {e}")

    if not r.found:
        console.print("[yellow]O VirusTotal nunca viu esse arquivo.[/]")
        return

    verdict = f"[{VERDICT_STYLE[r.verdict]}]{r.verdict}[/]"
    console.print(f"\nVeredito: {verdict}  ({r.malicious}/{r.total} engines detectaram)")
    if r.suspicious:
        console.print(f"Suspeito para {r.suspicious} engines")
    if r.name:
        console.print(f"Nome conhecido: {_safe(r.name)}")
    if r.threat_label:
        console.print(f"Classificação: [red]{_safe(r.threat_label)}[/]")
    console.print(f"Relatório: {r.url}")
    if r.from_cache:
        console.print("[dim](resultado do cache local)[/]")


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel", description="Mini-EDR educacional")
    sub = parser.add_subparsers(dest="command")

    p_proc = sub.add_parser("processes", help="lista processos em execução (padrão)")
    p_proc.add_argument("--full-hash", action="store_true", help="mostra o SHA-256 completo")
    p_proc.add_argument(
        "--suspicious-only", action="store_true", help="mostra só processos suspeitos"
    )
    p_proc.set_defaults(func=cmd_processes)

    p_vt = sub.add_parser("vt", help="consulta um hash ou arquivo no VirusTotal")
    p_vt.add_argument("target", help="hash SHA-256 ou caminho de um arquivo")
    p_vt.set_defaults(func=cmd_vt)

    p_watch = sub.add_parser("watch", help="monitora a pasta Downloads em tempo real")
    p_watch.add_argument("--path", help="pasta a monitorar (padrão: Downloads)")
    p_watch.add_argument("--no-vt", action="store_true", help="não consulta o VirusTotal")
    p_watch.set_defaults(func=cmd_watch)

    argv = sys.argv[1:]
    if not argv or argv[0] not in (*sub.choices, "-h", "--help"):
        # Sem subcomando: comportamento antigo (listar processos)
        argv = ["processes", *argv]
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

"""Ponto de entrada: python -m sentinel [comando]"""

from __future__ import annotations

import argparse
import os
import sys

from rich.console import Console
from rich.table import Table

from sentinel.process_monitor import collect_processes, sha256_file
from sentinel.signature import SignatureStatus
from sentinel.virustotal import VirusTotalClient, VirusTotalError

SIGNATURE_STYLE = {
    SignatureStatus.SIGNED: "green",
    SignatureStatus.UNSIGNED: "yellow",
    SignatureStatus.INVALID: "bold magenta",
    SignatureStatus.UNKNOWN: "dim",
}

console = Console()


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
            p.name,
            p.username or "-",
            f"[{sig_style}]{p.signature.value}[/]",
            sha,
            p.exe or "-",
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
        console.print(f"Arquivo: {target}\nSHA-256: {sha256}")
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

    if r.malicious >= 3:
        verdict = "[bold red]MALICIOSO[/]"
    elif r.malicious or r.suspicious:
        verdict = "[yellow]SUSPEITO[/]"
    else:
        verdict = "[green]LIMPO[/]"

    console.print(f"\nVeredito: {verdict}  ({r.malicious}/{r.total} engines detectaram)")
    if r.suspicious:
        console.print(f"Suspeito para {r.suspicious} engines")
    if r.name:
        console.print(f"Nome conhecido: {r.name}")
    if r.threat_label:
        console.print(f"Classificação: [red]{r.threat_label}[/]")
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

    argv = sys.argv[1:]
    if not argv or argv[0] not in (*sub.choices, "-h", "--help"):
        # Sem subcomando: comportamento antigo (listar processos)
        argv = ["processes", *argv]
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

"""Detecta arquivos cujo nome engana sobre o que eles realmente são."""

from __future__ import annotations

import os

# Extensões que executam algo com um duplo clique
DANGEROUS_EXTS = {
    ".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".bat", ".cmd", ".ps1",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".lnk",
}

# Extensões que parecem inofensivas e servem de isca
DECOY_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".csv", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar",
}

# Extensões normais para um arquivo que começa com 'MZ' (programa do Windows)
PE_EXTS = {
    ".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".drv", ".efi",
    ".ax", ".mui", ".pyd", ".node", ".xll", ".winmd",
}

# Caracteres invisíveis que mudam a direção do texto. Com o U+202E, o arquivo
# "fatura<U+202E>fdp.exe" aparece na tela como "faturaexe.pdf".
BIDI_CHARS = {chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))}


def reveal_bidi(text: str) -> str:
    """Troca os caracteres invisíveis de direção por um texto visível."""
    return "".join(f"<U+{ord(c):04X}>" if c in BIDI_CHARS else c for c in text)


def find_masquerading(path: str, is_executable: bool) -> list[str]:
    """Lista os truques encontrados no nome (vazia = nenhum)."""
    name = os.path.basename(path)
    stem, ext = os.path.splitext(name.lower())
    # rstrip: "fatura.pdf         .exe" usa espaços para esconder o .exe
    inner_ext = os.path.splitext(stem.rstrip())[1]

    warnings = []
    if any(c in BIDI_CHARS for c in name):
        warnings.append("Nome com caractere invisível que inverte o texto (T1036.002)")
    if ext in DANGEROUS_EXTS and inner_ext in DECOY_EXTS:
        warnings.append(f"Extensão dupla: parece {inner_ext}, mas é {ext} (T1036.007)")
    if is_executable and ext and ext not in PE_EXTS:
        warnings.append(f"É um programa, mas a extensão é {ext} (T1036.008)")
    return warnings

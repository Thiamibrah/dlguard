"""Interface en ligne de commande : dlguard scan | clean."""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .scanner import Entry, check_extracted, default_roots, find_duplicates, read_origin, walk, zip_summary
from .security import check_signatures, score

console = Console()
RISK_STYLE = {"ok": "green", "attention": "yellow", "suspect": "bold red", "cassé": "magenta"}


def human(n: float) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} To"


def plural(n: int, one: str, many: str) -> str:
    return one if n <= 1 else many


def short(p: Path) -> str:
    try:
        return "~\\" + str(p.relative_to(Path.home()))
    except ValueError:
        return str(p)


def analyse(roots: list[Path], signatures: bool = True) -> list[Entry]:
    with console.status("[bold]Parcours des dossiers..."):
        entries, dir_names = walk(roots)
    with console.status(f"[bold]Analyse de {len(entries)} fichiers..."):
        for e in entries:
            e.origin, e.referrer = read_origin(e.path)
            if e.kind == "archive":
                e.extracted = check_extracted(e, dir_names)
                if e.path.suffix.lower() == ".zip":
                    e.summary = zip_summary(e.path)
    with console.status("[bold]Recherche des doublons (empreinte SHA-256)..."):
        find_duplicates(entries)
    if signatures:
        with console.status("[bold]Vérification des signatures numériques..."):
            check_signatures(entries)
    for e in entries:
        score(e)
    return entries


def report(entries: list[Entry]) -> None:
    archives = [e for e in entries if e.kind == "archive"]
    unused = sorted((e for e in archives if not e.extracted and not e.empty and not e.dup_of),
                    key=lambda e: -e.mtime)
    risky = [e for e in entries if e.risk in ("attention", "suspect")]
    empty = [e for e in entries if e.empty]
    dups = [e for e in entries if e.dup_of and not e.protected]
    reclaim = sum(e.size for e in dups)
    n_susp = sum(e.risk == "suspect" for e in entries)

    console.print(Panel.fit(
        f"[bold]{len(entries)}[/] {plural(len(entries), 'fichier analysé', 'fichiers analysés')} · "
        f"[cyan]{len(unused)}[/] {plural(len(unused), 'archive jamais extraite', 'archives jamais extraites')} · "
        f"[red]{n_susp}[/] {plural(n_susp, 'suspect', 'suspects')} · "
        f"[yellow]{sum(e.risk == 'attention' for e in entries)}[/] à vérifier · "
        f"[magenta]{len(empty)}[/] {plural(len(empty), 'vide', 'vides')} · "
        f"[blue]{len(dups)}[/] {plural(len(dups), 'doublon', 'doublons')} ({human(reclaim)} récupérables)",
        title=f"dlguard {__version__}",
    ))

    if risky:
        t = Table(title="Exécutables à vérifier", title_justify="left", show_lines=False)
        t.add_column("Risque"); t.add_column("Fichier"); t.add_column("Signataire"); t.add_column("Raisons")
        for e in sorted(risky, key=lambda e: e.risk != "suspect"):
            t.add_row(f"[{RISK_STYLE[e.risk]}]{e.risk}[/]", short(e.path), e.signer or "—", ", ".join(e.reasons))
        console.print(t)

    if unused:
        t = Table(title="Archives jamais extraites", title_justify="left")
        t.add_column("Date"); t.add_column("Taille", justify="right"); t.add_column("Fichier"); t.add_column("Contenu")
        for e in unused:
            t.add_row(datetime.fromtimestamp(e.mtime).strftime("%Y-%m-%d"), human(e.size),
                      short(e.path), e.summary or "—")
        console.print(t)

    if dups:
        t = Table(title="Doublons (la copie à garder est indiquée)", title_justify="left")
        t.add_column("Taille", justify="right"); t.add_column("Doublon"); t.add_column("Copie gardée")
        for e in dups:
            t.add_row(human(e.size), short(e.path), short(e.dup_of))
        console.print(t)

    if empty:
        console.print(f"\n[magenta]{len(empty)} {plural(len(empty), 'fichier vide', 'fichiers vides')}[/] (installeurs cassés) : "
                      "lance [bold]dlguard clean --empty[/] pour les mettre à la Corbeille.")
    if dups:
        console.print(f"[blue]{len(dups)} {plural(len(dups), 'doublon', 'doublons')}[/] : [bold]dlguard clean --dups[/] libère {human(reclaim)}.")


def to_json(entries: list[Entry]) -> list[dict]:
    out = []
    for e in entries:
        d = {k: v for k, v in vars(e).items()}
        d["path"] = str(e.path)
        d["dup_of"] = str(e.dup_of) if e.dup_of else None
        d["mtime"] = datetime.fromtimestamp(e.mtime).isoformat(timespec="seconds")
        out.append(d)
    return out


def clean(entries: list[Entry], empty: bool, dups: bool, yes: bool) -> int:
    from send2trash import send2trash

    targets = [e for e in entries
               if (empty and e.empty) or (dups and e.dup_of and not e.protected)]
    if not targets:
        console.print("[green]Rien à nettoyer.[/]")
        return 0
    for e in targets:
        why = "vide" if e.empty else f"doublon de {short(e.dup_of)}"
        console.print(f"  • {short(e.path)} [dim]({why})[/]")
    total = sum(e.size for e in targets)
    if not yes:
        ans = console.input(f"\nEnvoyer ces {len(targets)} fichiers ({human(total)}) à la Corbeille ? [o/N] ")
        if ans.strip().lower() not in ("o", "oui", "y", "yes"):
            console.print("Annulé.")
            return 0
    done = 0
    for e in targets:
        try:
            send2trash(str(e.path))
            done += 1
        except OSError as exc:
            console.print(f"[red]Échec[/] {short(e.path)} : {exc}")
    console.print(f"[green]{done} fichiers envoyés à la Corbeille[/] ({human(total)}).")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="dlguard",
        description="Trie et sécurise tes téléchargements : archives oubliées, exécutables douteux, doublons.",
    )
    ap.add_argument("--version", action="version", version=f"dlguard {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="analyser sans rien modifier")
    s.add_argument("paths", nargs="*", type=Path, help="dossiers (défaut : Downloads, Desktop, Documents)")
    s.add_argument("--json", type=Path, metavar="FICHIER", help="exporter le résultat en JSON")
    s.add_argument("--no-sig", action="store_true", help="ne pas vérifier les signatures (plus rapide)")

    c = sub.add_parser("clean", help="envoyer fichiers vides et/ou doublons à la Corbeille")
    c.add_argument("paths", nargs="*", type=Path)
    c.add_argument("--empty", action="store_true", help="fichiers vides")
    c.add_argument("--dups", action="store_true", help="doublons")
    c.add_argument("-y", "--yes", action="store_true", help="ne pas demander de confirmation")

    a = ap.parse_args(argv)
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8")
    roots = [p.expanduser().resolve() for p in a.paths] or default_roots()
    t0 = time.perf_counter()

    if a.cmd == "scan":
        entries = analyse(roots, signatures=not a.no_sig)
        report(entries)
        if a.json:
            a.json.write_text(json.dumps(to_json(entries), ensure_ascii=False, indent=2), encoding="utf-8")
            console.print(f"Export JSON : {a.json}")
        console.print(f"[dim]Terminé en {time.perf_counter() - t0:.1f} s[/]")
        return 0

    if not (a.empty or a.dups):
        ap.error("clean : précise --empty et/ou --dups")
    entries = analyse(roots, signatures=False)
    return clean(entries, a.empty, a.dups, a.yes)


if __name__ == "__main__":
    raise SystemExit(main())

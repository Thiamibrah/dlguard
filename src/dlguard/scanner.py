"""Collecte des fichiers : archives, exécutables, fichiers vides et doublons."""
from __future__ import annotations

import hashlib
import os
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

ARCHIVE_EXT = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso"}
EXEC_EXT = {".exe", ".msi", ".msix", ".appx", ".apk", ".jar", ".scr", ".bat", ".cmd", ".ps1"}
SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "site-packages", "vendor",
    "__pycache__", ".dart_tool", "AppData", "$RECYCLE.BIN",
}
# Un fichier situé dans ces dossiers est une dépendance de projet : jamais supprimé.
PROTECTED_PARTS = {"lib", "libs", "dist", "target", "build", "bin", "obj", "out"}


@dataclass
class Entry:
    path: Path
    kind: str  # "archive" | "executable"
    size: int
    mtime: float
    protected: bool = False
    extracted: bool | None = None
    summary: str | None = None
    origin: str | None = None
    referrer: str | None = None
    signature: str | None = None
    signer: str | None = None
    risk: str = "ok"  # ok | attention | suspect | cassé
    reasons: list[str] = field(default_factory=list)
    dup_of: Path | None = None

    @property
    def empty(self) -> bool:
        return self.size == 0


def default_roots() -> list[Path]:
    home = Path.home()
    return [p for p in (home / "Downloads", home / "Desktop", home / "Documents") if p.is_dir()]


def _clean_stem(name: str) -> str:
    stem = name
    for ext in (".tar.gz", ".tar.xz", ".tar.bz2"):
        if stem.lower().endswith(ext):
            return stem[: -len(ext)]
    stem = Path(stem).stem
    return re.sub(r"\s*\(\d+\)$", "", stem)  # "fichier (1)" -> "fichier"


def walk(roots: list[Path], max_depth: int = 6) -> tuple[list[Entry], set[str]]:
    """Retourne les entrées intéressantes et l'ensemble des noms de dossiers vus."""
    entries: list[Entry] = []
    dir_names: set[str] = set()
    for root in roots:
        base_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root):
            cur = Path(dirpath)
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            if len(cur.parts) - base_depth >= max_depth:
                dirnames[:] = []
            dir_names.update(d.lower() for d in dirnames)
            for fn in filenames:
                ext = Path(fn).suffix.lower()
                kind = "archive" if ext in ARCHIVE_EXT else "executable" if ext in EXEC_EXT else None
                if not kind:
                    continue
                p = cur / fn
                try:
                    st = p.stat()
                except OSError:
                    continue
                rel_parts = {x.lower() for x in p.relative_to(root).parts[:-1]}
                entries.append(Entry(p, kind, st.st_size, st.st_mtime,
                                     protected=bool(rel_parts & PROTECTED_PARTS)))
    return entries, dir_names


def check_extracted(entry: Entry, dir_names: set[str]) -> bool:
    stem = _clean_stem(entry.path.name).lower()
    if stem in dir_names:
        return True
    try:
        siblings = [d.name.lower() for d in entry.path.parent.iterdir() if d.is_dir()]
    except OSError:
        return False
    return any(s.startswith(stem) or (len(s) >= 4 and stem.startswith(s)) for s in siblings)


_BADGE = re.compile(r"^(\[!\[|!\[|<|\[\!|---|```)")


def zip_summary(path: Path) -> str | None:
    """Première phrase utile du README contenu dans un zip, sans l'extraire."""
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            readmes = sorted(
                (n for n in names if re.fullmatch(r"([^/]+/)?readme(\.md|\.txt|\.rst)?", n, re.I)),
                key=len,
            )
            if readmes:
                text = z.read(readmes[0])[:8000].decode("utf-8", "replace")
                title, desc = None, None
                for line in text.splitlines():
                    line = line.strip()
                    if not line or _BADGE.match(line):
                        continue
                    if line.startswith("#"):
                        title = title or line.lstrip("# ").strip()
                        continue
                    desc = re.sub(r"[*_`]", "", line)
                    break
                parts = [x for x in (title, desc) if x]
                if parts:
                    return " — ".join(parts)[:160]
            return f"{len(names)} fichiers"
    except (zipfile.BadZipFile, OSError, NotImplementedError):
        return None


def read_origin(path: Path) -> tuple[str | None, str | None]:
    """Lit le flux NTFS Zone.Identifier ajouté par le navigateur au téléchargement."""
    try:
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as fh:
            data = fh.read()
    except OSError:
        return None, None
    host = re.search(r"^HostUrl=(.+)$", data, re.M)
    ref = re.search(r"^ReferrerUrl=(.+)$", data, re.M)
    return (host.group(1).strip() if host else None, ref.group(1).strip() if ref else None)


def _hash(path: Path) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:  # fichier cloud non disponible, verrouillé...
        return None
    return h.hexdigest()


def _keeper_rank(e: Entry) -> tuple:
    in_downloads = "downloads" in (x.lower() for x in e.path.parts)
    # On garde en priorité : copie protégée, hors Downloads, la plus ancienne, chemin le plus court.
    return (not e.protected, in_downloads, e.mtime, len(str(e.path)))


def find_duplicates(entries: list[Entry]) -> None:
    by_size: dict[int, list[Entry]] = {}
    for e in entries:
        if e.size > 0:
            by_size.setdefault(e.size, []).append(e)
    for group in by_size.values():
        if len(group) < 2:
            continue
        by_hash: dict[str, list[Entry]] = {}
        for e in group:
            h = _hash(e.path)
            if h:
                by_hash.setdefault(h, []).append(e)
        for same in by_hash.values():
            if len(same) < 2:
                continue
            same.sort(key=_keeper_rank)
            keeper = same[0]
            for e in same[1:]:
                if e.kind == "executable" and _same_package(e.path, keeper.path):
                    continue  # ex. x86/ et x64/ d'un même logiciel : copies voulues
                e.dup_of = keeper.path


def _same_package(a: Path, b: Path) -> bool:
    """Vrai si les deux fichiers sont dans le même dossier de logiciel ou de projet."""
    try:
        common = Path(os.path.commonpath([a, b]))
    except ValueError:
        return False
    return len(common.parts) > len(Path.home().parts) + 2  # plus profond que ~\Documents\X

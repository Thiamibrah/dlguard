"""Génère docs/demo.gif : un faux dossier Téléchargements analysé par dlguard.

Usage (Windows) : python demo/make_gif.py
Aucun fichier personnel n'apparaît : tout est créé dans un dossier temporaire.
"""
from __future__ import annotations

import glob
import io
import os
import random
import shutil
import subprocess
import tempfile
import unicodedata
import zipfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from rich.console import Console
from rich.segment import Segment
from rich.terminal_theme import NIGHT_OWLISH as THEME

import dlguard.cli as cli

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "demo.gif"
WIDTH_CHARS = 126


# --------------------------------------------------------------------------- bac à sable
def _zip(path: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        for name, data in files.items():
            z.writestr(name, data)


def _origin(path: Path, url: str) -> None:
    subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"Set-Content -LiteralPath '{path}' -Stream Zone.Identifier "
         f"-Value \"[ZoneTransfer]`r`nZoneId=3`r`nHostUrl={url}\""],
        check=True,
    )


def build_sandbox(base: Path) -> list[Path]:
    rnd = random.Random(42)
    dl, docs = base / "Downloads", base / "Documents"
    dl.mkdir(parents=True)
    docs.mkdir()

    _zip(dl / "nmap-scripts-main.zip", {
        "nmap-scripts-main/README.md": b"# nmap-scripts\n\nScripts NSE pour auditer un reseau local.\n",
        "nmap-scripts-main/scripts.tar": rnd.randbytes(310_000)})
    _zip(dl / "awesome-selfhosted-master.zip", {
        "awesome-selfhosted-master/README.md": b"# Awesome-Selfhosted\n\nA list of Free Software network services.\n",
        "awesome-selfhosted-master/data.bin": rnd.randbytes(1_250_000)})
    _zip(dl / "DVWA-master.zip", {
        "DVWA-master/README.md": b"# Damn Vulnerable Web Application\n\nPHP/MySQL web application that is damn vulnerable.\n",
        "DVWA-master/dvwa.bin": rnd.randbytes(1_050_000)})
    _zip(dl / "cours-reseaux-L3.zip", {f"cours/chap{i}.pdf": rnd.randbytes(150_000) for i in range(1, 6)})
    _zip(dl / "projet-final.zip", {"projet-final/main.py": b"print('ok')\n"})
    (dl / "projet-final").mkdir()

    photos = {f"IMG_{i:04d}.jpg": rnd.randbytes(700_000) for i in range(6)}
    _zip(dl / "photos-vacances.zip", photos)
    _zip(docs / "photos-vacances.zip", photos)

    apphost = sorted(glob.glob(r"C:\Program Files\dotnet\sdk\*\AppHostTemplate\apphost.exe"))
    if not apphost:
        raise SystemExit("apphost.exe introuvable (installe le SDK .NET) : il sert d'exécutable non signé.")
    unsigned = Path(apphost[-1])
    for name, url in [("Facture_Decembre.pdf.exe", "https://mega.example/f/8Hq2"),
                      ("xk7rq2mz.exe", "http://dl.free-soft.example/xk7rq2mz.exe"),
                      ("outil-usb-portable.exe", "https://github.com/example/usb-tool/releases")]:
        shutil.copy(unsigned, dl / name)
        _origin(dl / name, url)
    (dl / "vlc-setup.exe").write_bytes(b"")
    return [dl, docs]


# --------------------------------------------------------------------------- rendu
FONT = ImageFont.truetype(r"C:\Windows\Fonts\consola.ttf", 15)
BOLD = ImageFont.truetype(r"C:\Windows\Fonts\consolab.ttf", 15)
CW = FONT.getlength("M")
LH = 20
PAD, BAR = 18, 34
BG, FG = (30, 31, 41), (220, 220, 210)


def render_lines(entries) -> list[list[Segment]]:
    rec = Console(record=True, width=WIDTH_CHARS, file=io.StringIO(),
                  force_terminal=True, color_system="truecolor")
    cli.console = rec
    cli.report(entries)
    return list(Segment.split_and_crop_lines(rec._record_buffer, WIDTH_CHARS, pad=False))


def text_line(s: str, color=FG) -> list[Segment]:
    from rich.style import Style
    return [Segment(s, Style(color=f"rgb{color}"))]


def _box_arms(ch: str) -> tuple[set[str], int] | None:
    """Pour un caractère de dessin de boîte : bras (up/down/left/right) et épaisseur."""
    if not "─" <= ch <= "╿":
        return None
    name = unicodedata.name(ch, "")
    arms: set[str] = set()
    words = name.replace("BOX DRAWINGS ", "").split()
    for w in words:
        if w == "HORIZONTAL":
            arms |= {"left", "right"}
        elif w == "VERTICAL":
            arms |= {"up", "down"}
        elif w.lower() in ("up", "down", "left", "right"):
            arms.add(w.lower())
    return arms, 2 if "HEAVY" in words else 1


def draw(lines: list[list[Segment]], total_rows: int) -> Image.Image:
    w = round(PAD * 2 + CW * WIDTH_CHARS)
    h = BAR + PAD * 2 + LH * total_rows
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, BAR], fill=(44, 45, 58))
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 22, 11, 26 + i * 22, 23], fill=c)
    d.text((w // 2, BAR // 2), "dlguard — Windows PowerShell", font=FONT, fill=(170, 170, 180), anchor="mm")
    y = BAR + PAD
    for segs in lines:
        col = 0
        for seg in segs:
            st = seg.style
            color = tuple(st.color.get_truecolor(THEME)) if st and st.color else FG
            if max(color) < 150:  # couleurs trop sombres sur fond noir dans ce thème
                color = tuple(min(255, int(c * 1.9) + 40) for c in color)
            if st and st.dim:
                color = tuple(int(c * 0.65) for c in color)
            font = BOLD if st and st.bold else FONT
            for ch in seg.text:
                x = PAD + col * CW
                box = _box_arms(ch)
                if box:  # tracé à la main : lignes continues, sans trous entre les rangées
                    arms, wd = box
                    cx, cy = x + CW / 2, y + LH / 2
                    lc = tuple(int(c * 0.55) for c in FG) if color == FG else color
                    if "left" in arms: d.line([(x, cy), (cx, cy)], fill=lc, width=wd)
                    if "right" in arms: d.line([(cx, cy), (x + CW, cy)], fill=lc, width=wd)
                    if "up" in arms: d.line([(cx, y), (cx, cy)], fill=lc, width=wd)
                    if "down" in arms: d.line([(cx, cy), (cx, y + LH)], fill=lc, width=wd)
                elif ch != " ":
                    d.text((x, y + 2), ch, font=font, fill=color)
                col += 1
        y += LH
    return img

def main() -> None:
    os.environ.setdefault("COLUMNS", str(WIDTH_CHARS))
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        roots = build_sandbox(base)
        cli.console = Console(quiet=True)
        entries = cli.analyse(roots)
        # Chemins affichés comme « ~\Downloads\... »
        cli.short = lambda p: "~\\" + str(Path(p).relative_to(base))
        out_lines = render_lines(entries)

    prompt = "PS C:\\Users\\demo> "
    cmd = "dlguard scan"
    rows = len(out_lines) + 3
    frames, durations = [], []

    def add(lines, ms):
        frames.append(draw(lines, rows))
        durations.append(ms)

    add([text_line(prompt)], 700)
    for i in range(1, len(cmd) + 1):
        add([text_line(prompt) + text_line(cmd[:i], (255, 255, 255))], 70)
    head = [text_line(prompt) + text_line(cmd, (255, 255, 255))]
    add(head, 400)
    for i, spin in enumerate("|/-\\|/-\\|/"):
        msg = "Analyse de 10 fichiers..." if i < 5 else "Vérification des signatures numériques..."
        add(head + [text_line(f"{spin} {msg}", (102, 217, 239))], 110)
    for n in range(2, len(out_lines) + 1, 2):
        add(head + out_lines[:n], 70)
    add(head + out_lines, 6000)

    pal = [f.convert("P", palette=Image.Palette.ADAPTIVE, colors=160) for f in frames]
    OUT.parent.mkdir(exist_ok=True)
    pal[0].save(OUT, save_all=True, append_images=pal[1:], duration=durations, loop=0, optimize=True)
    print(f"{OUT} : {len(frames)} images, {OUT.stat().st_size / 1024:.0f} Ko")


if __name__ == "__main__":
    main()

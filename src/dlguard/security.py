"""Vérification de signature Authenticode et score de risque des exécutables."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from .scanner import Entry

SIGNABLE = {".exe", ".msi", ".msix", ".appx", ".scr"}

_PS_SCRIPT = r"""
param($In, $Out)
$paths = Get-Content -LiteralPath $In -Encoding UTF8 | ConvertFrom-Json
$res = foreach ($p in $paths) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
    $n = $null; if ($s.SignerCertificate) { $n = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
    $st = [string]$s.Status
    if ($st -ne 'Valid' -and $s.SignerCertificate -and $s.SignerCertificate.NotAfter -lt (Get-Date)) { $st = 'Expired' }
    [pscustomobject]@{ p = $p; status = $st; signer = $n }
  } catch { [pscustomobject]@{ p = $p; status = 'Error'; signer = $null } }
}
ConvertTo-Json -InputObject @($res) -Compress | Out-File -LiteralPath $Out -Encoding UTF8
"""


def check_signatures(entries: list[Entry]) -> None:
    """Un seul appel PowerShell pour tous les fichiers (bien plus rapide qu'un appel par fichier)."""
    if sys.platform != "win32":
        return
    targets = [e for e in entries if e.path.suffix.lower() in SIGNABLE and e.size > 0]
    if not targets:
        return
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "check.ps1").write_text(_PS_SCRIPT, encoding="utf-8-sig")
        (t / "in.json").write_text(json.dumps([str(e.path) for e in targets]), encoding="utf-8")
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
             str(t / "check.ps1"), str(t / "in.json"), str(t / "out.json")],
            capture_output=True, timeout=600,
        )
        out = t / "out.json"
        if not out.exists():
            return
        results = json.loads(out.read_text(encoding="utf-8-sig") or "[]")
    by_path = {r["p"]: r for r in results}
    for e in targets:
        r = by_path.get(str(e.path))
        if r:
            e.signature, e.signer = r["status"], r["signer"]


_DOUBLE_EXT = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|mp[34]|txt|zip|rar)\.(exe|scr|bat|cmd|msi|ps1)$", re.I
)
_RANDOM_NAME = re.compile(r"[a-z0-9]{6,12}")


def _looks_random(stem: str) -> bool:
    """'sgumhmp5' oui, 'setup2' non : contient un chiffre et très peu de voyelles."""
    if not _RANDOM_NAME.fullmatch(stem) or not any(c.isdigit() for c in stem):
        return False
    letters = [c for c in stem if c.isalpha()]
    return bool(letters) and sum(c in "aeiouy" for c in letters) / len(letters) < 0.25


_CRACK = re.compile(r"crack|keygen|activator|kmsauto|kms[ _-]?pico|loader\.exe|serial", re.I)


def _downloaded_area(path: Path) -> bool:
    return any(p.lower() in ("downloads", "desktop", "téléchargements", "bureau") for p in path.parts)


def score(e: Entry) -> None:
    """Attribue un niveau de risque lisible avec les raisons.

    Calibrage : « suspect » doit rester rare et mériter qu'on s'y arrête.
    Un fichier non signé seul n'est qu'à « vérifier » (beaucoup de petits outils libres ne sont pas signés).
    """
    if e.kind != "executable":
        return
    if e.empty:
        e.risk, e.reasons = "cassé", ["fichier vide (téléchargement interrompu ou copie ratée)"]
        return
    # Fichier produit localement (build, dépendance de projet) : pas venu d'Internet, on ne note pas.
    if e.protected and not e.origin:
        return
    from_web = bool(e.origin) or _downloaded_area(e.path)
    pts, why = 0, []

    if _DOUBLE_EXT.search(e.path.name):
        pts += 4
        why.append("double extension (technique classique de malware)")
    if _CRACK.search(str(e.path)):
        pts += 3
        why.append("crack/activateur (vecteur de malware très courant)")

    if e.path.suffix.lower() in SIGNABLE:
        if e.signature == "NotSigned":
            if from_web:
                pts += 2
                why.append("non signé")
        elif e.signature == "Expired":
            pts += 1
            why.append(f"certificat expiré ({e.signer})")
        elif e.signature and e.signature != "Valid":
            pts += 4
            why.append(f"signature invalide ou altérée ({e.signature})")
    elif e.origin and e.path.suffix.lower() in {".bat", ".cmd", ".ps1"}:
        pts += 2
        why.append("script téléchargé depuis Internet")

    signed_ok = e.signature == "Valid"
    if e.origin and e.origin.startswith("http://"):
        pts += 1
        why.append("téléchargé sans HTTPS")
    if not signed_ok and _looks_random(e.path.stem):
        pts += 2
        why.append("nom de fichier aléatoire")

    e.reasons = why
    e.risk = "ok" if pts == 0 else "attention" if pts <= 2 else "suspect"

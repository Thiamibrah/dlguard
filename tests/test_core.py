import sys
import zipfile
from pathlib import Path

import pytest

from dlguard.scanner import Entry, check_extracted, find_duplicates, walk, zip_summary
from dlguard.security import score


def test_extracted_detection(tmp_path: Path):
    (tmp_path / "outil-main.zip").write_bytes(b"x")
    (tmp_path / "outil-main").mkdir()
    (tmp_path / "jamais.zip").write_bytes(b"x")
    entries, dirs = walk([tmp_path])
    got = {e.path.name: check_extracted(e, dirs) for e in entries}
    assert got == {"outil-main.zip": True, "jamais.zip": False}


def test_duplicates_keep_copy_outside_downloads(tmp_path: Path):
    dl, docs = tmp_path / "Downloads", tmp_path / "Documents"
    dl.mkdir(); docs.mkdir()
    (dl / "a.zip").write_bytes(b"pareil")
    (docs / "a.zip").write_bytes(b"pareil")
    (docs / "b.zip").write_bytes(b"autre!")
    entries, _ = walk([tmp_path])
    find_duplicates(entries)
    dup = [e for e in entries if e.dup_of]
    assert len(dup) == 1 and dup[0].path.parent.name == "Downloads"


def test_protected_lib_never_marked_for_deletion(tmp_path: Path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "x.jar").write_bytes(b"jar")
    (tmp_path / "x.jar").write_bytes(b"jar")
    entries, _ = walk([tmp_path])
    find_duplicates(entries)
    assert not any(e.dup_of and e.protected for e in entries)


def test_zip_summary_reads_readme(tmp_path: Path):
    z = tmp_path / "proj.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("proj-main/README.md", "[![CI](x)](y)\n# Mon Outil\n\nScanne les ports.\n")
    assert zip_summary(z) == "Mon Outil — Scanne les ports."


def _exe(name: str, **kw) -> Entry:
    return Entry(Path(name), "executable", 100, 0.0, **kw)


def test_risk_levels():
    e = _exe("facture.pdf.exe", signature="NotSigned"); score(e)
    assert e.risk == "suspect"
    e = _exe("sgumhmp5.exe", signature="Valid", signer="DOCTOR WEB", origin="https://drweb.com/x"); score(e)
    assert e.risk == "ok"
    e = _exe("Downloads/sgumhmp5.exe", signature="NotSigned"); score(e)
    assert e.risk == "suspect" and "nom de fichier aléatoire" in e.reasons
    e = Entry(Path("vide.exe"), "executable", 0, 0.0); score(e)
    assert e.risk == "cassé"


def test_calibration_avoids_false_alarms():
    # Petit outil libre non signé dans Downloads : à vérifier, pas suspect.
    e = _exe("Downloads/DS4Windows.exe", signature="NotSigned"); score(e)
    assert e.risk == "attention"
    # Certificat simplement expiré : pas une signature falsifiée.
    e = _exe("Downloads/LocalSend.exe", signature="Expired", signer="Tien Do Nam",
             origin="https://github.com/x"); score(e)
    assert e.risk == "attention"
    # Exécutable compilé localement dans un projet : ignoré.
    e = _exe("Documents/proj/bin/Debug/app.exe", signature="NotSigned", protected=True); score(e)
    assert e.risk == "ok"
    # Script perso jamais téléchargé : ignoré.
    e = _exe("Documents/WEB/run.bat"); score(e)
    assert e.risk == "ok"
    # Crack : suspect.
    e = _exe("Documents/Astah/Crack/keymaker.jar"); score(e)
    assert e.risk == "suspect"


@pytest.mark.skipif(sys.platform != "win32", reason="Authenticode = Windows")
def test_winsig_unsigned_and_double_extension(tmp_path: Path):
    from dlguard import winsig
    f = tmp_path / "Downloads" / "facture.pdf.exe"
    f.parent.mkdir()
    f.write_bytes(b"MZ" + b"\0" * 1000)
    status, signer = winsig.verify(str(f))
    assert status == "NotSigned" and signer is None

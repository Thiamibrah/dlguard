"""Vérification Authenticode native via WinVerifyTrust (ctypes).

Bien plus rapide que Get-AuthenticodeSignature : pas de démarrage de PowerShell et
aucune requête réseau (pas de téléchargement de listes de révocation), ce qui compte
beaucoup sur une connexion lente ou instable.
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

STATUS = {
    0: "Valid",
    0x800B0100: "NotSigned",          # TRUST_E_NOSIGNATURE
    0x800B0003: "NotSigned",          # TRUST_E_SUBJECT_FORM_UNKNOWN
    0x800B0001: "NotSigned",          # TRUST_E_PROVIDER_UNKNOWN
    0x800B0101: "Expired",            # CERT_E_EXPIRED
    0x80096010: "HashMismatch",       # TRUST_E_BAD_DIGEST : fichier modifié après signature
    0x800B0109: "UntrustedRoot",      # CERT_E_UNTRUSTEDROOT
    0x800B010C: "Revoked",            # CERT_E_REVOKED
    0x800B0111: "Distrusted",         # TRUST_E_EXPLICIT_DISTRUST
    0x800B0004: "NotTrusted",         # TRUST_E_SUBJECT_NOT_TRUSTED
}

if sys.platform == "win32":
    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    _ACTION = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))

    _wintrust = ctypes.WinDLL("wintrust")
    _crypt32 = ctypes.WinDLL("crypt32")
    _wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
    _wintrust.WinVerifyTrust.restype = ctypes.c_long
    _wintrust.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
    _wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
    _wintrust.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.c_void_p
    _wintrust.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    _wintrust.WTHelperGetProvCertFromChain.restype = ctypes.c_void_p
    _crypt32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                            ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
    _crypt32.CertGetNameStringW.restype = wintypes.DWORD

    _WTD_UI_NONE, _WTD_REVOKE_NONE, _WTD_CHOICE_FILE = 2, 0, 1
    _VERIFY, _CLOSE = 1, 2
    _CACHE_ONLY = 0x1000 | 0x10  # WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
    _CERT_NAME_SIMPLE_DISPLAY_TYPE = 4


def _signer(state: int) -> str | None:
    prov = _wintrust.WTHelperProvDataFromStateData(state)
    if not prov:
        return None
    sgnr = _wintrust.WTHelperGetProvSignerFromChain(prov, 0, False, 0)
    if not sgnr:
        return None
    cert = _wintrust.WTHelperGetProvCertFromChain(sgnr, 0)
    if not cert:
        return None
    # CRYPT_PROVIDER_CERT : DWORD cbStruct, puis PCCERT_CONTEXT pCert (aligné sur un pointeur)
    pcert = ctypes.c_void_p.from_address(cert + ctypes.sizeof(ctypes.c_void_p)).value
    if not pcert:
        return None
    buf = ctypes.create_unicode_buffer(256)
    n = _crypt32.CertGetNameStringW(pcert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf, 256)
    return buf.value if n > 1 else None


def verify(path: str) -> tuple[str, str | None]:
    """Retourne (statut, signataire). Statut : Valid, NotSigned, Expired, HashMismatch..."""
    fi = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), path, None, None)
    wd = WINTRUST_DATA()
    wd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wd.dwUIChoice = _WTD_UI_NONE
    wd.fdwRevocationChecks = _WTD_REVOKE_NONE
    wd.dwUnionChoice = _WTD_CHOICE_FILE
    wd.pFile = ctypes.pointer(fi)
    wd.dwStateAction = _VERIFY
    wd.dwProvFlags = _CACHE_ONLY
    rc = _wintrust.WinVerifyTrust(None, ctypes.byref(_ACTION), ctypes.byref(wd)) & 0xFFFFFFFF
    try:
        signer = _signer(wd.hWVTStateData) if wd.hWVTStateData else None
    finally:
        wd.dwStateAction = _CLOSE
        _wintrust.WinVerifyTrust(None, ctypes.byref(_ACTION), ctypes.byref(wd))
    status = STATUS.get(rc, f"Error 0x{rc:08X}")
    if status == "NotSigned":
        signer = None
    return status, signer

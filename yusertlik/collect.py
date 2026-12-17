"""Canlı sistemden "olgu" (facts) sözlüğü toplar. Yalnızca okur, hiçbir ayarı değiştirmez.

Değer bulunamazsa None, okuma izni yoksa "DENIED" yazılır; kontroller bunları
"bilinmiyor" sayar. Parola gibi gizli değerler okunmaz, yalnızca var olup olmadıkları.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

DENIED = "DENIED"


def _reg(path: str, name: str):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except FileNotFoundError:
        return None
    except PermissionError:
        return DENIED


def _ps(script: str):
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                             capture_output=True, text=True, timeout=60).stdout.strip()
        return json.loads(out) if out else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def _first(*values):
    """Grup ilkesi (Policies) değeri varsa o geçerlidir, yoksa yerel ayar."""
    return next((v for v in values if v is not None), None)


def collect_windows() -> dict:
    fw = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    fwp = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
    ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
    pol = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    dfn = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
    dfnp = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"

    listening = _ps("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,"
                    "OwningProcess | ConvertTo-Json -Compress") or []
    if isinstance(listening, dict):
        listening = [listening]
    guest = _ps("Get-LocalUser | Where-Object { $_.SID -like '*-501' } | "
                "Select-Object -ExpandProperty Enabled | ConvertTo-Json")
    return {
        "platform": "windows",
        "fw_domain": _first(_reg(fwp + r"\DomainProfile", "EnableFirewall"),
                            _reg(fw + r"\DomainProfile", "EnableFirewall")),
        "fw_private": _first(_reg(fwp + r"\PrivateProfile", "EnableFirewall"),
                             _reg(fw + r"\StandardProfile", "EnableFirewall")),
        "fw_public": _first(_reg(fwp + r"\PublicProfile", "EnableFirewall"),
                            _reg(fw + r"\PublicProfile", "EnableFirewall")),
        "smb1_server": _reg(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"),
        "smb1_client_start": _reg(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"),
        "smb_signing_required": _reg(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                                     "RequireSecuritySignature"),
        "rdp_deny": _reg(ts, "fDenyTSConnections"),
        "rdp_nla": _reg(ts + r"\WinStations\RDP-Tcp", "UserAuthentication"),
        "uac_lua": _reg(pol, "EnableLUA"),
        "uac_admin_prompt": _reg(pol, "ConsentPromptBehaviorAdmin"),
        "autologon": _reg(wl, "AutoAdminLogon"),
        "autologon_password_set": _reg(wl, "DefaultPassword") not in (None, "", DENIED),
        "llmnr": _reg(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"),
        "wdigest": _reg(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                        "UseLogonCredential"),
        "lsa_ppl": _reg(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"),
        "defender_rt_disabled": _first(_reg(dfnp, "DisableRealtimeMonitoring"),
                                       _reg(dfn, "DisableRealtimeMonitoring")),
        "ps_scriptblock_logging": _reg(
            r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
            "EnableScriptBlockLogging"),
        "guest_enabled": guest,
        "listening": [{"addr": c["LocalAddress"], "port": c["LocalPort"]} for c in listening],
    }


def parse_sshd(text: str) -> dict[str, str]:
    """sshd_config: ilk geçen değer geçerlidir (OpenSSH kuralı). Match blokları atlanır."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, value = line.partition(" ")
        if key.lower() == "match":
            break
        out.setdefault(key.lower(), value.strip().lower())
    return out


def collect_linux() -> dict:
    def read(p):
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    passwd = read("/etc/passwd") or ""
    sshd = read("/etc/ssh/sshd_config")
    try:
        shadow_mode = os.stat("/etc/shadow").st_mode & 0o777
    except OSError:
        shadow_mode = None
    try:
        ss = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True, timeout=20).stdout
    except OSError:
        ss = ""
    listening = []
    for line in ss.splitlines():
        parts = line.split()
        if len(parts) >= 4 and (m := re.match(r"^(.*):(\d+)$", parts[3])):
            listening.append({"addr": m.group(1).strip("[]"), "port": int(m.group(2))})
    return {
        "platform": "linux",
        "sshd": parse_sshd(sshd) if sshd is not None else None,
        "uid0_users": [l.split(":")[0] for l in passwd.splitlines()
                       if l.count(":") >= 3 and l.split(":")[2] == "0"],
        "shadow_mode": shadow_mode,
        "listening": listening,
    }


def collect() -> dict:
    if sys.platform == "win32":
        return collect_windows()
    if sys.platform.startswith("linux"):
        return collect_linux()
    raise RuntimeError("Desteklenmeyen işletim sistemi; --snapshot kullanın.")

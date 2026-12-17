"""Sertleştirme kontrolleri. Her kontrol olgulara bakar: True geçti, False kaldı, None bilinmiyor."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

DENIED = "DENIED"
# Ağa açık olmaması gereken servis portları.
RISKY_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 1433: "MSSQL", 3306: "MySQL",
               3389: "RDP", 5432: "PostgreSQL", 5800: "VNC", 5900: "VNC", 6379: "Redis",
               9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
_LOOPBACK = ("127.", "::1", "localhost")


@dataclass
class Check:
    id: str
    platform: str
    severity: str
    title: str
    fix: str
    test: Callable[[dict], bool | None]


@dataclass
class Result:
    check: Check
    passed: bool | None
    note: str = ""


def _v(f, key):
    value = f.get(key)
    return None if value == DENIED else value


def _eq(key, good, default=None):
    """Değer yoksa Windows varsayılanı (`default`) geçerlidir; varsayılan bilinmiyorsa None."""
    def t(f):
        if f.get(key) == DENIED:
            return None
        value = _v(f, key)
        if value is None:
            return None if default is None else default == good
        return value == good
    return t


def _not(key, bad):
    """Değer yoksa güvenli varsayılan (geçti); okunamadıysa bilinmiyor."""
    return lambda f: None if f.get(key) == DENIED else _v(f, key) != bad


def _smb1(f):
    if _v(f, "smb1_server") == 1:
        return False
    return _v(f, "smb1_client_start") in (None, 4)  # sürücü yok ya da devre dışı


def _rdp(f):
    if _v(f, "rdp_deny") == 1:
        return True
    if _v(f, "rdp_deny") is None:
        return None
    return _v(f, "rdp_nla") == 1


def _ports(f) -> tuple[bool, str]:
    open_ = sorted({(c["port"], RISKY_PORTS[c["port"]]) for c in f.get("listening") or []
                    if c["port"] in RISKY_PORTS and not str(c["addr"]).startswith(_LOOPBACK)})
    return not open_, ", ".join(f"{p}/{n}" for p, n in open_)


def _sshd(key, ok, default):
    def t(f):
        cfg = f.get("sshd")
        return None if cfg is None else ok(cfg.get(key, default))
    return t


CHECKS = [
    Check("win-fw-domain", "windows", "high", "Güvenlik duvarı açık (Etki alanı)",
          "Set-NetFirewallProfile -Profile Domain -Enabled True", _eq("fw_domain", 1)),
    Check("win-fw-private", "windows", "high", "Güvenlik duvarı açık (Özel)",
          "Set-NetFirewallProfile -Profile Private -Enabled True", _eq("fw_private", 1)),
    Check("win-fw-public", "windows", "high", "Güvenlik duvarı açık (Genel)",
          "Set-NetFirewallProfile -Profile Public -Enabled True", _eq("fw_public", 1)),
    Check("win-smb1", "windows", "high", "SMBv1 kapalı",
          "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol", _smb1),
    Check("win-smb-signing", "windows", "low", "SMB imzalama zorunlu",
          "Set-SmbServerConfiguration -RequireSecuritySignature $true",
          _eq("smb_signing_required", 1)),
    Check("win-rdp-nla", "windows", "high", "RDP kapalı ya da NLA zorunlu",
          "Sistem > Uzak Masaüstü > 'Ağ Düzeyinde Kimlik Doğrulaması' iste", _rdp),
    Check("win-uac", "windows", "high", "UAC açık",
          "HKLM\\...\\Policies\\System EnableLUA = 1", _eq("uac_lua", 1)),
    Check("win-uac-prompt", "windows", "medium", "Yöneticiye UAC onayı soruluyor",
          "ConsentPromptBehaviorAdmin = 2 veya 5",
          lambda f: None if _v(f, "uac_admin_prompt") is None else _v(f, "uac_admin_prompt") != 0),
    Check("win-autologon", "windows", "high", "Parolası kayıt defterinde duran otomatik giriş yok",
          "Winlogon\\DefaultPassword değerini sil, AutoAdminLogon = 0",
          lambda f: not (str(_v(f, "autologon")) == "1" and f.get("autologon_password_set"))),
    Check("win-wdigest", "windows", "high", "WDigest açık metin parola saklamıyor",
          "SecurityProviders\\WDigest UseLogonCredential = 0", _not("wdigest", 1)),
    Check("win-lsa-ppl", "windows", "low", "LSA korumalı süreç (RunAsPPL)",
          "Control\\Lsa RunAsPPL = 1 (yeniden başlatma gerekir)",
          lambda f: None if f.get("lsa_ppl") == DENIED else (_v(f, "lsa_ppl") or 0) >= 1),
    Check("win-llmnr", "windows", "low", "LLMNR kapalı (Responder saldırısına karşı)",
          "GPO: DNS İstemcisi > Çok noktaya yayın ad çözümlemesini kapat",
          _eq("llmnr", 0, default=1)),  # ilke yoksa LLMNR açıktır
    Check("win-defender-rt", "windows", "high", "Defender gerçek zamanlı koruma açık",
          "Windows Güvenliği > Virüs ve tehdit koruması > Gerçek zamanlı koruma",
          _not("defender_rt_disabled", 1)),
    Check("win-ps-logging", "windows", "low", "PowerShell betik bloğu günlüğü açık",
          "GPO: PowerShell > Betik Bloğu Günlüğünü aç",
          _eq("ps_scriptblock_logging", 1, default=0)),  # ilke yoksa kapalıdır
    Check("win-guest", "windows", "medium", "Konuk (Guest) hesabı kapalı",
          "Disable-LocalUser -SID (Get-LocalUser | ? SID -like '*-501').SID",
          lambda f: None if f.get("guest_enabled") is None else not f["guest_enabled"]),
    Check("ssh-root", "linux", "high", "SSH ile root parola girişi kapalı",
          "sshd_config: PermitRootLogin prohibit-password (ya da no)",
          _sshd("permitrootlogin", lambda v: v != "yes", "prohibit-password")),
    Check("ssh-password", "linux", "medium", "SSH parola ile girişi kapalı (yalnız anahtar)",
          "sshd_config: PasswordAuthentication no",
          _sshd("passwordauthentication", lambda v: v == "no", "yes")),
    Check("ssh-empty", "linux", "high", "SSH boş parolaya izin vermiyor",
          "sshd_config: PermitEmptyPasswords no",
          _sshd("permitemptypasswords", lambda v: v == "no", "no")),
    Check("ssh-x11", "linux", "low", "SSH X11 yönlendirme kapalı", "sshd_config: X11Forwarding no",
          _sshd("x11forwarding", lambda v: v == "no", "no")),
    Check("ssh-maxauth", "linux", "low", "SSH deneme sınırı 4 veya altı", "sshd_config: MaxAuthTries 4",
          _sshd("maxauthtries", lambda v: v.isdigit() and int(v) <= 4, "6")),
    Check("linux-uid0", "linux", "high", "root dışında UID 0 hesap yok",
          "Fazla UID 0 hesabını kaldır ya da UID'sini değiştir",
          lambda f: f.get("uid0_users") in (None, ["root"])),
    Check("linux-shadow", "linux", "high", "/etc/shadow herkese okunamıyor", "chmod 640 /etc/shadow",
          lambda f: None if f.get("shadow_mode") is None else not f["shadow_mode"] & 0o004),
]


def evaluate(facts: dict) -> list[Result]:
    plat = facts.get("platform")
    results = [Result(c, c.test(facts)) for c in CHECKS if c.platform == plat]
    if uid0 := facts.get("uid0_users"):
        for r in results:
            if r.check.id == "linux-uid0" and r.passed is False:
                r.note = ", ".join(u for u in uid0 if u != "root")
    ok, detail = _ports(facts)
    port_check = Check("open-ports", plat, "medium", "Riskli servis portları ağa kapalı",
                       "Servisi kapat, 127.0.0.1'e bağla ya da güvenlik duvarında engelle",
                       lambda f: ok)
    results.append(Result(port_check, ok, detail))
    return results


def score(results: list[Result]) -> int:
    """Değerlendirilebilen kontrollerin önem ağırlıklı yüzdesi (100 = tam sertleştirilmiş)."""
    w = {"high": 3, "medium": 2, "low": 1}
    known = [r for r in results if r.passed is not None]
    total = sum(w[r.check.severity] for r in known)
    return round(100 * sum(w[r.check.severity] for r in known if r.passed) / total) if total else 0

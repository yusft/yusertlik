import json
from pathlib import Path

from yusertlik import evaluate, score
from yusertlik.collect import parse_sshd

SNAP = Path(__file__).resolve().parent.parent / "snapshots"


def _results(name):
    return {r.check.id: r for r in evaluate(json.loads((SNAP / name).read_text(encoding="utf-8")))}


def test_zayif_windows():
    r = _results("windows-zayif.json")
    for failed in ("win-fw-public", "win-smb1", "win-rdp-nla", "win-uac-prompt",
                   "win-autologon", "win-wdigest", "win-defender-rt", "win-guest", "open-ports"):
        assert r[failed].passed is False, failed
    assert r["win-fw-domain"].passed is True
    # İlke tanımlı değil -> Windows varsayılanı: LLMNR açık, betik günlüğü kapalı.
    assert r["win-llmnr"].passed is False
    assert r["win-ps-logging"].passed is False
    # 3306 yalnızca 127.0.0.1'de; 445 riskli listede değil.
    assert r["open-ports"].note == "23/Telnet, 3389/RDP"


def test_saglam_windows_tam_puan():
    res = list(_results("windows-saglam.json").values())
    assert all(x.passed for x in res), [x.check.id for x in res if not x.passed]
    assert score(res) == 100


def test_okunamayan_deger_bilinmiyor():
    facts = json.loads((SNAP / "windows-saglam.json").read_text(encoding="utf-8"))
    facts["wdigest"] = "DENIED"
    facts["fw_public"] = None
    r = {x.check.id: x for x in evaluate(facts)}
    assert r["win-wdigest"].passed is None
    assert r["win-fw-public"].passed is None


def test_linux_sunucu():
    r = _results("linux-sunucu.json")
    assert r["ssh-root"].passed is False
    assert r["ssh-password"].passed is False     # varsayılan "yes"
    assert r["ssh-empty"].passed is True         # varsayılan "no"
    assert r["ssh-maxauth"].passed is False      # varsayılan 6
    assert r["linux-uid0"].passed is False and r["linux-uid0"].note == "yedek"
    assert r["linux-shadow"].passed is False     # 0644
    assert "6379/Redis" in r["open-ports"].note


def test_sshd_ayristirma():
    cfg = parse_sshd("# yorum\nPermitRootLogin no\nPermitRootLogin yes\n"
                     "PasswordAuthentication no  # satır sonu\nMatch User ali\n  PasswordAuthentication yes\n")
    assert cfg == {"permitrootlogin": "no", "passwordauthentication": "no"}

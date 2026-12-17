# yusertlik

Bir Windows ya da Linux makinenin temel sertleştirme ayarlarını denetler, her maddeye GEÇTİ / KALDI / ? verir, kalanlar için nasıl düzeltileceğini yazar ve önem ağırlıklı bir sertlik puanı çıkarır.

Yalnızca okur; hiçbir ayarı değiştirmez. Parola gibi gizli değerleri okumaz, yalnızca var olup olmadıklarına bakar. Python 3.10+ standart kütüphanesi.

## Kontroller

**Windows:** güvenlik duvarı (üç profil), SMBv1, SMB imzalama, RDP + NLA, UAC ve yönetici onayı, kayıt defterinde parolalı otomatik giriş, WDigest, LSA koruması (RunAsPPL), LLMNR, Defender gerçek zamanlı koruma, PowerShell betik bloğu günlüğü, Konuk hesabı.

**Linux:** SSH root girişi, parola ile giriş, boş parola, X11 yönlendirme, deneme sınırı, root dışı UID 0 hesap, `/etc/shadow` izinleri.

**İkisi de:** ağa açık riskli servis portları (Telnet, FTP, RDP, VNC, veritabanları, Redis …). `127.0.0.1`'e bağlı olanlar sayılmaz.

Grup ilkesi (Policies) değeri varsa yerel ayarın önüne geçer. Değer hiç yoksa Windows varsayılanı kullanılır (ör. ilke yoksa LLMNR açıktır); varsayılanı sürüme bağlı olanlar `?` kalır ve puana katılmaz.

## Kullanım

```bash
python -m yusertlik                          # bu makineyi denetle
python -m yusertlik --save olgular.json      # denetle ve toplanan olguları kaydet
python -m yusertlik --snapshot snapshots/windows-zayif.json
python -m yusertlik --json
```

```
Platform: windows   Sertlik puani: 94/100
[KALDI ] DUSUK  LLMNR kapalı (Responder saldırısına karşı)
                  Duzeltme: GPO: DNS İstemcisi > Çok noktaya yayın ad çözümlemesini kapat
[GECTI ] YUKSEK Güvenlik duvarı açık (Genel)
...
```

Yüksek önemli bir madde kalırsa çıkış kodu `1` olur.

## Test

```bash
pip install pytest
python -m pytest
```

## Yapı

```
yusertlik/
  collect.py   canlı olgu toplama (winreg + PowerShell / Linux dosyaları + ss)
  checks.py    kontrol tanımları, puan
  cli.py       komut satırı
snapshots/     zayıf ve sağlam Windows, örnek Linux sunucu olguları
tests/         pytest
```

Toplama ile değerlendirme ayrıdır: kontroller kayıtlı olgular üzerinde her işletim sisteminde test edilebilir.

## Sınırlar

CIS Benchmark'ın tamamı değil, en çok istismar edilen ayarların bir alt kümesidir. Yönetici olmadan bazı değerler okunamayabilir. sshd için yalnızca ana `sshd_config` dosyası okunur; `Include` ile eklenen dosyalara ve `Match` bloklarına bakılmaz.

## Lisans

MIT

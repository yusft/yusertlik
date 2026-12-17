# yusertlik

Bilgisayarının güvenlik ayarlarını kontrol eder, 100 üzerinden puan verir ve eksikleri nasıl düzelteceğini yazar. Windows ve Linux'ta çalışır.

## Neleri kontrol eder

**Windows:** güvenlik duvarı, SMBv1, Uzak Masaüstü (NLA), UAC, parolalı otomatik giriş, WDigest, LSA koruması, LLMNR, Defender, PowerShell günlüğü, Konuk hesabı

**Linux:** SSH ayarları (root girişi, parola girişi, boş parola), root dışında UID 0 hesap, `/etc/shadow` izinleri

**İkisi de:** dışarıya açık riskli portlar (Telnet, FTP, RDP, VNC, veritabanları, Redis)

Sadece okur, hiçbir ayarı değiştirmez. Parolaları okumaz.

## Kurulum

Python 3.10 veya üstü gerekir. Harici paket kullanmaz.

```bash
git clone https://github.com/yusft/yusertlik.git
cd yusertlik
```

## Kullanım

```bash
python -m yusertlik                                         # bu bilgisayarı denetle
python -m yusertlik --snapshot snapshots/windows-zayif.json # örnek sonucu gör
python -m yusertlik --json
```

Yönetici olarak çalıştırırsan daha fazla ayar okunur.

Örnek çıktı:

```
Platform: windows   Sertlik puani: 94/100
[KALDI ] DUSUK  LLMNR kapalı (Responder saldırısına karşı)
                  Duzeltme: GPO: DNS İstemcisi > Çok noktaya yayın ad çözümlemesini kapat
[GECTI ] YUKSEK Güvenlik duvarı açık (Genel)
```

`?` ile gösterilen maddeler okunamamıştır ve puana katılmaz.

## Test

```bash
pip install pytest
python -m pytest
```

## Sorumluluk Reddi

Bu araç eğitim ve savunma amaçlı geliştirilmiştir. Yalnızca sahibi olduğun ya da test etmek için açık izin aldığın sistemlerde kullan. Aracın kullanımından doğan tüm sorumluluk kullanıcıya aittir; geliştirici, yanlış kullanım veya ortaya çıkabilecek herhangi bir zarardan sorumlu tutulamaz.

## Lisans

MIT

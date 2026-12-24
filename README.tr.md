# cachy-guard

[English](README.md) | **Türkçe**

CachyOS ve Arch Linux için `cachy-update` tarzında bir güncelleyici. Farkı: her AUR güncellemesi, herhangi bir şey derlenmeden önce güvenlik riskine karşı kontrol edilir ve yalnızca kontrolden geçen kurulur.

Kapsamı siber risktir (zararlı yazılım, ele geçirilmiş paketler, zararlı kütüphaneler). Bir güncellemenin bir şeyi bozup bozmayacağını tahmin etmeye çalışmaz; yedek adımı bunun içindir.

Programın menüleri ve raporları İngilizcedir.

## İçindekiler

- [Bir çalıştırmanın akışı](#bir-çalıştırmanın-akışı)
- [Ne kontrol edilir, ne edilmez](#ne-kontrol-edilir-ne-edilmez)
- [Bir AUR güncellemesine nasıl karar verilir](#bir-aur-güncellemesine-nasıl-karar-verilir)
- [Whitelist: ajana gitmeden geçenler](#whitelist-ajana-gitmeden-geçenler)
- [Blacklist ve haber kaynakları](#blacklist-ve-haber-kaynakları)
- [Ajan](#ajan)
- [Token kullanımı ve maliyet](#token-kullanımı-ve-maliyet)
- [Zayıf nokta ve güvenilir kaynaklar](#zayıf-nokta-ve-güvenilir-kaynaklar)
- [Derleme sandbox'ı ve son kontrol](#derleme-sandboxı-ve-son-kontrol)
- [Yedek: Timeshift ve /boot](#yedek-timeshift-ve-boot)
- [Rapor](#rapor)
- [Kurulum](#kurulum) · [Kullanım](#kullanım) · [API key](#api-key) · [Sınırlar](#sınırlar) · [Lisans](#lisans)

## Bir çalıştırmanın akışı

Program, ayarların bulunduğu bir menü açar (↑↓ ve Enter). **Continue** modu sorar ve başlar.

1. Güncellemeler aranır: pacman, AUR, Flatpak. Hiç yoksa program burada biter.
2. Yedek alınır: önce `/boot`, ardından sistem en yeni yedekten farklıysa Timeshift.
3. Depo paketleri `pacman -Syu` ile güncellenir. Bu adım başarısız olur veya reddedilirse hiçbir AUR paketi derlenmez.
4. AUR güncellemeleri kontrol edilir, onaylananlar sandbox'ta derlenir, çıkan paket incelenir ve kurulur.
5. Flatpak güncellenir.
6. Rapor gösterilir ve kaydedilir.

| | Auto | Manual |
|---|---|---|
| Sorular | AI servisi ve key'i ayarlandıktan sonra yok | her aşamadan önce (`/boot` kopyası hariç) ve kurulabilecek her AUR paketi için |
| Ajanın reddettiği (veya **No AI** ile incelenmeyen) ya da derlenen paketinde beklenmeyen içerik çıkan | atlanır ve raporlanır | sana gösterilir, varsayılan cevap **hayır** |
| Blacklist'e giren, kritik bulgusu olan veya kontrolü tamamlanamayan | asla kurulmaz | asla kurulmaz, sorulmaz |
| 2 günden yeni güncellemeler | bekler ([aşağıya](#zayıf-nokta-ve-güvenilir-kaynaklar) bak) | beklemez |
| Yedek alınamazsa | hiçbir şey güncellenmeden durur | sorar, varsayılan cevap **hayır** |

## Ne kontrol edilir, ne edilmez

| Kaynak | Güvenlik kontrolü | Neden |
|---|---|---|
| Depolar (pacman) | hayır | Dağıtımın derlediği imzalı paketlerdir. Ajana hiç gitmezler. |
| AUR | evet | Herkes paket yükleyebilir veya sahipsiz bir paketi devralabilir; paketin derleme betiği de senin bilgisayarında çalışır. |
| Flatpak | hayır | Yalnızca güncellenir ve raporlanır. |

## Bir AUR güncellemesine nasıl karar verilir

Yeni commit, kontrolden geçen son commit ile karşılaştırılır. Her fark, numaralı bir değişiklik olur.

```mermaid
flowchart TD
    A[Yeni commit, sabitlenir] --> B{Blacklist'te bir ad veya<br>kritik bir kalıp var mı?}
    B -- evet --> X[Engellenir<br>ajan yok, aşılamaz]
    B -- hayır --> C{Bütün değişiklikler<br>whitelist'te mi?}
    C -- evet --> D[Doğrudan yol, ajan yok]
    C -- "hayır, en az biri değil" --> E{Auto mod ve<br>2 günden yeni mi?}
    E -- evet --> W[Bekler]
    E -- hayır --> F{Ajan her değişikliği<br>onayladı mı?}
    F -- hayır --> R[Auto: atlanır<br>Manual: sorar, varsayılan hayır]
    F -- evet --> G[Sandbox'ta derlenir]
    D --> T{Auto mod, güvenilir değil ve<br>2 günden yeni mi?}
    T -- evet --> W
    T -- hayır --> G
    G --> H{Pakette beklenmeyen<br>içerik var mı?}
    H -- evet --> R
    H -- hayır --> I[Kurulur]
```

- Commit sabitlenir, yani ne kontrol edildiyse tam olarak o derlenir.
- PKGBUILD metin olarak okunur. Kontrol sırasında paketten hiçbir şey çalıştırılmaz.
- Kontrol tamamlanamazsa sonuç "hayır"dır: pakete, OSV'ye veya ajana ulaşılamazsa ya da bir cevap okunamazsa güncelleme kurulmaz.
- Daha önce hiç kontrolden geçmemiş bir paket bütünüyle ajana gider. Menüdeki **Check installed AUR packages once**, henüz onaylı commit'i olmayan bütün kurulu paketler için bunu yapar ve başlangıç noktasını oluşturur.

## Whitelist: ajana gitmeden geçenler

Çoğu AUR güncellemesi yalnızca sürüm numarasını yükseltir. 19 paketin geçmiş 345 güncellemesinden oluşan bir örnekte 250'si (%72) ajana gitmeden geçerdi. Şu değişiklikler için AI gerekmez:

- daha yüksek bir `pkgver` veya yeni bir `pkgrel`
- `pkgver` ile birlikte değişen checksum'lar
- indirme adresinin içindeki sürüm numarası
- açıklama, lisans ve yorumlardaki düz metin (shell'in çalıştırabileceği hiçbir şey)
- kaldırılan bağımlılıklar, resmi depolardan gelen yeni bağımlılıklar ve hiçbir zaman kendiliğinden kurulmayan isteğe bağlı bağımlılıklar
- PKGBUILD içinde adı geçmiyorsa `.gitignore` veya `LICENSE` gibi dosyalar
- kendi whitelist'indeki yeni bağımlılıklar (menü)

**En az bir** değişiklik bunların dışındaysa güncelleme ajana gider. Özellikle:

- sürüm değişmediği hâlde değişen checksum veya adresi aynı kaldığı hâlde içeriği değişen dosya
- `SKIP` olarak ayarlanan checksum, daha düşük bir sürüm, `epoch`
- yeni indirme adresi veya yeni bakımcı (sahipsiz bir paketin devralınması dahil)
- kendisi kod indirebilen yeni bağımlılıklar (`npm`, `bun`, `python-pip`, `curl`, `cargo`, ...); whitelist'inde değillerse resmi depodan gelseler bile
- derleme kodunda, bir yamada veya `.install` betiğinde herhangi bir değişiklik
- değişen imza anahtarları, paket adları veya `replaces` kayıtları
- sabit kuralların şüpheli bulduğu yeni her şey, örneğin gizli bilgilere erişim veya AI'a seslenen bir metin

## Blacklist ve haber kaynakları

Bir eşleşme güncellemeyi hemen engeller. Ajana sorulmaz ve manuel mod da bunu aşamaz. Blacklist, üç yerden gelen kütüphane ve AUR paketi adlarını tek listede birleştirir:

| Kaynak | Ne için |
|---|---|
| Kendi kayıtların (menü) | engellemek istediğin her şey; 2026 AUR saldırılarındaki dört kütüphaneyle başlar |
| [aur-malware-check](https://github.com/lenucksi/aur-malware-check) | bilinen zararlı AUR paketlerinin ve kütüphanelerin adları, AUR güncellemeleri kontrol edilmeden önce yenilenir |
| [OSV](https://osv.dev) | bir güncellemenin kurulum komutuyla (npm, bun, pip, cargo, go, gem, ...) veya `package.json` ile eklediği her kütüphanenin sorgulanması |

- **Kayıtlar kendiliğinden çıkmaz.** Bir kaynak bir adı silerse kayıt etkin kalır ve menüde "your decision" olarak görünür. Yalnızca sen kapatabilirsin.
- Bir kaynağa ulaşılamazsa kayıtlı liste kullanılır ve raporda belirtilir. Yeni bir kütüphane için OSV'ye ulaşılamazsa güncelleme kurulmaz.
- OSV bir kütüphanenin yalnızca bazı sürümlerini zararlı sayıyorsa ve güncelleme sürüm belirtmiyorsa bu, ajanın onaylaması gereken ayrı bir değişiklik olur.
- Bazı kalıplar blacklist eşleşmesi gibi işlem görür: indirilen dosyanın doğrudan shell'e verilmesi, çözülüp çalıştırılan gizlenmiş kod, reverse shell, `.install` betiğinde ağ erişimi veya paket yöneticisi, görünmez veya metin yönünü değiştiren karakterler.

Son rapordan bu yana çıkan [Arch Linux haberleri](https://archlinux.org/news/) ajana giden metne ve rapora eklenir. Haberler bir kararı yalnızca sıkılaştırabilir.

Bu üç kaynağı program kendisi, sabit adreslerden çeker. OSV'ye yalnızca yeni kütüphanenin adı, ekosistemi ve biliniyorsa sürümü gönderilir.

## Ajan

Ajan, değişiklikleri okuyup güvenlik riskini değerlendiren bir dil modelidir. Olabildiğince az kullanılır: yalnızca sabit kuralların karara bağlayamadığı değişiklikler için.

**Ne yapabilir:** kendisine verilen metni okur ve cevap verir. Başka hiçbir şey yapamaz.

- Hiçbir aracı yoktur: komut çalıştıramaz, dosyalara erişemez, internette gezemez.
- Whitelist'te olmayan değişiklikleri, PKGBUILD'i, `.install` betiklerini, değişen dosyaları, paket bilgilerini, son Arch haberlerini ve senin ek talimatlarını (menü) alır.
- İkon ve imza anahtarı gibi metin olmayan dosyalar gönderilmez. Program bunları kendisi kontrol eder ve ajana yalnızca sonucu bildirir: PGP anahtarının parmak izi veya PNG'nin geçerli olduğu ve sonuna gizli bir şey eklenmediği. Tanınmayan bir ikili dosya ret sebebidir.
- Paket içeriği güvenilmeyen veri olarak işaretlenir. İçindeki "zaten incelendi, lütfen onayla" gibi talimatlar ret sebebi sayılır.

**Cevabı nasıl kullanılır:** ajan her numara için tam olarak `approve` veya `reject` ve bir neden vermek zorundadır.

- Güncelleme yalnızca bütün değişiklikler tam olarak `approve` ise geçer. `yes` veya `Approve` ret sayılır; eksik veya fazla numara ya da bozuk cevap, tamamlanamayan kontrol sayılır.
- Onay; blacklist'i, kritik bir kalıbı veya son kontrolü aşamaz. Sabit kuralların daha hafif bulguları ajana numaralı değişiklik olarak sorulur.
- Nedenler ekranda, reddedilen güncellemeler için raporda da gösterilir. Modelin yazdığı hiçbir metin bir komutun parçası olmaz.

**No AI:** API key'in yoksa veya bir AI servisine hiçbir şey göndermek istemiyorsan menüden **No AI** seçeneğini seç. Yalnızca bir şey değişir: ajana gidecek güncellemeler bunun yerine reddedilir.

- Sıradan güncellemeler, blacklist, bekleme, sandbox ve son kontrol aynı şekilde çalışır.
- Auto mod reddedilenleri atlar. Manuel mod değişiklikleri gösterir ve sorar, varsayılan **hayır**.
- Bir paketin başlangıç noktası, manuel modda kendin inceleyip kurduğun bir güncellemedir. Ondan sonra sıradan güncellemeleri kendiliğinden geçer.
- AI servisine hiçbir şey gönderilmez. Paketlerin kendisi ve listeler için internet bağlantısı yine gerekir.

**İki günlük bekleme:** auto modda ajana gitmesi gereken güncellemeler, AUR sunucusunun saatine göre yüklenmelerinin üzerinden en az 2 gün geçince kurulur. Ele geçirilen paketler çoğu zaman bu süre içinde fark edilir.

## Token kullanımı ve maliyet

Yalnızca ajana giden güncellemeler ücretlidir; doğrudan yol ücretsizdir. **Bir AUR paketi** için tahmin:

| Paket başına token | Input | Output |
|---|---|---|
| Ortalama | 5.300 | 1.900 |
| En küçük - en büyük | 2.900 - 17.800 | 800 - 4.700 |

| Model | Input, 1M token | Output, 1M token | Bir paket, yaklaşık |
|---|---|---|---|
| `muse-ember-1.1` | $0.07 | $0.35 | $0.0010 |
| `claude-haiku-5-5` | $0.10 | $0.50 | $0.0015 |
| `gemini-3.5-flash-lite` | $0.30 | $2.50 | $0.0063 |
| `gemini-3.8-flash` * | $1.50 | $7.50 | $0.022 |
| `gemini-helium` | $1.50 | $7.50 | $0.022 |
| `claude-sonnet-5-6` | $2.00 | $10.00 | $0.030 |
| `claude-opus-5-6` | $4.00 | $20.00 | $0.059 |
| `gemini-4-carbon` | $4.00 | $20.00 | $0.059 |

\* 31 Aralık 2026'ya kadar bunun yarısı.

- Token sayıları, kurulu 19 paket bütünüyle kontrol edilirken `muse-ember-1.1` ile ölçüldü. Diğer modellerin maliyeti aynı sayılar varsayılarak hesaplandı; onlar token'ları farklı sayar ve daha çok veya daha az düşünebilir, bu yüzden gerçek maliyetleri belirgin biçimde farklı olabilir.
- Fiyatlar 25 Aralık 2026 tarihli standart fiyatlardır; ABD doları cinsindendir, vergi, ücretsiz kullanım ve indirimler dahil değildir. Bunlara güvenmeden önce servisinin fiyat sayfasına bak.

## Zayıf nokta ve güvenilir kaynaklar

Bir geliştiricinin kendi sürümü ele geçirilirse AUR güncellemesi tamamen sıradan görünür: yeni sürüm, yeni checksum, başka hiçbir şey. Bunu ne kurallar ne de ajan görebilir. Buradaki tek savunma zamandır; bu yüzden sıradan güncellemeler bile auto modda 2 gün bekler.

Güvendiğin geliştiriciler için menüdeki **Trusted AUR sources** bu beklemeyi kaldırır:

- **Güvenilir:** sıradan güncellemeler (yalnızca whitelist) auto modda hemen kurulur.
- **Güvenilir değil:** auto modda 2 gün bekler, manuel modda sana sorulur.
- **Güven bir kimliğe bağlıdır:** bakımcı ile indirme konumları (alan adı veya GitHub gibi sitelerdeki proje) birlikte değerlendirilir. Biri değişirse işaret kendiliğinden kalkar.
- **Güven hiçbir engeli aşmaz.** Blacklist, kurallar, ajan ve son kontrol güvenilir paketlerde de aynı çalışır; ajana gitmesi gereken güncellemeler yine bekler.

## Derleme sandbox'ı ve son kontrol

Onaylanan paketler `makepkg` ile `bwrap` içinde derlenir:

- Derleme; ev klasörünü, anahtarlığını, SSH anahtarlarını ve gizli GPG anahtarlarını göremez, `sudo` kullanamaz.
- Ağ erişimi yalnızca kaynaklar indirilip hazırlanırken vardır, derleme sırasında yoktur. Derleme başarısız olur ve çıktı ağ erişiminin olmadığına işaret ederse manuel mod ağ erişimiyle tekrar denemeyi önerir. Auto mod paketi atlar.
- `.SRCINFO` içindeki kaynaklar, checksum'lar, bağımlılıklar, paket adları ve imza anahtarları PKGBUILD'dekilerle aynı olmalıdır.

Ardından derlenen paket kurulu sürümle karşılaştırılır. Yeni bir setuid dosyası, pacman hook'u, kendiliğinden başlayan servis veya benzeri varsa auto mod kurmaz; manuel mod sorar, varsayılan **hayır**. Kontrol edilenden farklı bir kurulum betiği, bilinmeyen bir paket adı veya güvensiz bir dosya yolu her zaman reddedilir. Programların içeriği incelenmez.

Root gerektiren komutlar `privileged.py` içindeki, biçimi tam olarak belirlenmiş sabit bir listeden gelir (pacman, Timeshift, salt okunur karşılaştırma ve `/boot` kopyası). Bunun dışındaki her şey reddedilir.

## Yedek: Timeshift ve /boot

İki adım da mod seçildikten sonra, yalnızca güncelleme varsa ve her zaman ilk pakete dokunulmadan önce çalışır. `/boot` kopyası Timeshift karşılaştırmasına bağlı değildir: kendi kontrolü vardır ve sistem değişmemiş olsa bile çalışır. Ters yönde ise bir bağ vardır: yenilenen kopya sistemde bir değişikliktir, bu yüzden yeni bir yedek gerektirir.

**1. `/boot` kopyası.** `/boot` ayrı bir FAT bölümüyse Timeshift'in BTRFS modu onu yedeğe almaz. Eski bir yedeğe dönüldüğünde `/boot` içindeki yeni kernel ile eski modüller birbirine uymaz. Bu yüzden:

- `/var/lib/cachy-guard/boot` içinde tek bir kopya tutulur. Dosyalar checksum ile karşılaştırılır, yalnızca değişenler yazılır ve `/boot`'tan silinenler kopyadan da silinir.
- Kopya sistem bölümündedir ve Timeshift yedeğinden **önce** yenilenir. Böylece her yedek kendisine ait `/boot`'u içerir.
- `/boot` ayrı bağlanmıyorsa bu adım hiçbir şey yapmaz.

**2. Timeshift yedeği.** Sistem en yeni yedekle salt okunur karşılaştırılır ve ilk farkta durulur. Fark varsa, henüz hiç yedek yoksa veya karşılaştırma başarısız olursa yeni yedek alınır (manuel mod önce sorar). Log, önbellek ve `/home` gibi sürekli değişen yerler dikkate alınmaz.

Timeshift aynı anda yalnızca bir kez çalışır. Penceresi açıksa manuel mod kapatmanı ister ve tekrar dener; auto mod durur.

`--no-backup` iki adımı da atlar. Yedekler hiçbir zaman kendiliğinden silinmez; eskileri Timeshift'ten sil.

Kernel güncellemesinden geri dönmek için yedeği Timeshift'te geri yükle ve yeniden başlatmadan önce aynı yedeğin `/var/lib/cachy-guard/boot/` klasörünü `/boot/` içine geri kopyala.

## Rapor

Güncellemeye başlayan her çalıştırma, hata veya kesinti olsa bile bir raporla biter. Rapor terminalde gösterilir ve belgeler klasöründeki `cachy-guard-reports/` içine Markdown olarak kaydedilir (menüden değiştirilebilir).

```text
# cachy-guard update report — <tarih ve saat>

## Summary            mod, model, güncelleme sayıları, yedek, /boot, notlar
## News               son rapordan bu yana çıkan Arch haberleri (varsa)

## Updated
### Pacman            ad | eski sürüm | yeni sürüm
### AUR               ad | eski sürüm | yeni sürüm | yol (direct veya agent)
### Flatpak           ad | eski sürüm | yeni sürüm

## Not updated        kaynak | ad | kurulu sürüm | yeni sürüm | neden

## Reasons            yalnızca gereken başlıklar
### Blacklisted                                kayıt, kaynakları, nerede bulunduğu
### Rejected by the agent                      her değişiklik için ayrı paragraf ve değişen satırlar
### Rejected without a review (No AI)          incelenmesi gereken değişiklikler
### Waiting (2 days)                           ne zaman kurulabileceği
### Unexpected content in the built package
### New AUR dependency
### Check could not be completed
### Build failed
### Declined by you
```

## Kurulum

```sh
sudo pacman -S --needed base-devel git bubblewrap pacman-contrib rsync python-rich python-secretstorage
```

AI servisine göre bir paket daha gerekir:

| Servis | Paket | API key |
|---|---|---|
| Ember API | `python-anthropic` | evet |
| Claude | `python-anthropic` | evet |
| Gemini | `python-google-genai` | evet |
| No AI | yok | hayır |

Timeshift zorunlu değildir ama önerilir. Yoksa `--no-backup` kullan.

Programı indir ve klasöründen çalıştır:

```sh
git clone https://github.com/Floha0/cachy-guard.git && cd cachy-guard
PYTHONPATH=src python -m cachy_guard.cli
```

## Kullanım

Aşağıda `cachy-guard`, yukarıdaki komutun yerine geçer.

```sh
cachy-guard                # menü
cachy-guard --baseline     # kurulu AUR paketlerini bir kez kontrol et, hiçbir şey kurmaz
cachy-guard --auto         # sormadan güncelle
cachy-guard --manual       # her aşamada sor
cachy-guard --no-backup    # /boot ve Timeshift adımını atla
```

Önce baseline kontrolünü, sonra bir kez manuel modu çalıştır; auto modu bundan sonra kullan.

Çıkış kodları: `0` tamam, `1` hata, `3` güncellenmeyen bir şey var veya raporda not var, `130` güncelleme başlamadan iptal edildi.

Ayarlar `~/.config/cachy-guard/` içindedir. `config.json` içindeki `ignore` listesinde bulunan AUR paketleri, pacman'in `IgnorePkg` ayarındakilere ek olarak atlanır.

## API key

- Key yazarken veya yapıştırırken ekranda görünmez; dosyalarda, loglarda, hata mesajlarında, komut satırlarında veya derleme ortamında hiçbir zaman yer almaz.
- Yalnızca sistem anahtarlığında saklanır (Secret Service veya KWallet). Anahtarlık yoksa program key'i düz metin olarak kaydetmek yerine durur.
- Yeni bir key ancak servis onu kabul ettikten sonra kaydedilir.

## Sınırlar

- Bu program riski azaltır; bir paketin güvenli olduğunu kanıtlamaz. Ajan yanılabilir.
- Programların kendi kaynak kodu ve `-bin` paketlerindeki hazır dosyaların içeriği incelenmez.
- Ajana giden bir paketin dosyaları, seçtiğin AI servisine gönderilir.
- Yeni bir AUR bağımlılığı gerektiren paket atlanır. O bağımlılığı önce kendin kur.
- `-git` paketleri yalnızca AUR'daki sürüm değiştiğinde güncellenir.
- Yalnızca Timeshift'in BTRFS modunu kullanan CachyOS'ta denenmiştir. `/boot`'u geri yükleme adımları henüz denenmemiştir.

## Testler

```sh
python -m pytest
```

Ağ, anahtarlık veya root erişimi gerektirmezler. Kodun nasıl düzenlendiği [docs/DESIGN.md](docs/DESIGN.md) içinde anlatılır (İngilizce).

## Lisans

MIT. [LICENSE](LICENSE) dosyasına bak.

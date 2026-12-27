# cachy-guard

[English](README.md) | **Türkçe**

CachyOS ve Arch Linux için `cachy-update` tarzında bir güncelleyici. Farkı: her AUR güncellemesi, herhangi bir şey derlenmeden önce güvenlik riskine karşı kontrol edilir ve yalnızca kontrolden geçen kurulur. Depo ve Flatpak paketleri bu kontrol olmadan güncellenir.

Kapsamı siber risktir (zararlı yazılım, ele geçirilmiş paketler, zararlı kütüphaneler). Bir güncellemenin bir şeyi bozup bozmayacağını tahmin etmeye çalışmaz; yedek adımı bunun içindir.

## İçindekiler

- [Bir çalıştırmanın akışı](#bir-çalıştırmanın-akışı)
- [Bir AUR güncellemesine nasıl karar verilir](#bir-aur-güncellemesine-nasıl-karar-verilir)
- [Whitelist: ajana gitmeden geçenler](#whitelist-ajana-gitmeden-geçenler)
- [Blacklist ve haber kaynakları](#blacklist-ve-haber-kaynakları)
- [Ajan](#ajan)
- [Token kullanımı ve maliyet](#token-kullanımı-ve-maliyet)
- [Zayıf nokta ve güvenilir kaynaklar](#zayıf-nokta-ve-güvenilir-kaynaklar)
- [Derleme sandbox'ı ve son kontrol](#derleme-sandboxı-ve-son-kontrol)
- [Yedek: Timeshift ve /boot](#yedek-timeshift-ve-boot)
- [Rapor](#rapor)
- [Kurulum](#kurulum) · [Kullanım](#kullanım) · [API key](#api-key) · [Sınırlar](#sınırlar) · [Güvenlik](#güvenlik) · [Lisans](#lisans)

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
| Sorular | baştaki `sudo` şifresi ve anahtarlığın açılması dışında yok | her aşamadan önce (`/boot` kopyası hariç) ve kurulabilecek her AUR paketi için |
| Ajanın reddettiği (veya **No AI** ile incelenmeyen) ya da derlenen paketinde beklenmeyen içerik çıkan | atlanır ve raporlanır | sana gösterilir, varsayılan cevap **hayır** |
| Blacklist'e giren, kritik bulgusu olan veya kontrolü tamamlanamayan | asla kurulmaz | asla kurulmaz, sorulmaz |
| 2 günden yeni güncellemeler | bekler ([aşağıya](#zayıf-nokta-ve-güvenilir-kaynaklar) bak) | beklemez |
| Yedek alınamazsa | hiçbir şey güncellenmeden durur | sorar, varsayılan cevap **hayır** |

## Bir AUR güncellemesine nasıl karar verilir

Yeni commit, kontrolden geçen veya senin onayladığın son commit ile karşılaştırılır. Her fark, numaralı bir değişiklik olur.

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

- Her AUR güncellemesinde değişen satırlar ekranda gösterilir; güncelleme geçse de beklese de reddedilse de.
- Commit sabitlenir, yani ne kontrol edildiyse tam olarak o derlenir. Yüklenme zamanı ve bakımcı bundan sonra okunur.
- PKGBUILD metin olarak okunur. Kontrol sırasında paketten hiçbir şey çalıştırılmaz.
- Kontrol tamamlanamazsa sonuç "hayır"dır: pakete, OSV'ye veya ajana ulaşılamazsa ya da bir cevap okunamazsa güncelleme kurulmaz.
- Daha önce hiç kontrolden geçmemiş bir paket bütünüyle ajana gider. Menüdeki **Check installed AUR packages once**, henüz onaylı commit'i olmayan bütün kurulu paketler için bunu yapar ve başlangıç noktasını oluşturur.

## Whitelist: ajana gitmeden geçenler

Çoğu AUR güncellemesi yalnızca sürüm numarasını yükseltir. 19 paketin geçmiş 345 güncellemesinden oluşan bir örnekte 223'ü (%65) ajana gitmeden geçerdi.

- **Doğrudan geçer:** yeni checksum'larıyla birlikte daha yüksek bir sürüm, indirme adresinin içindeki sürüm numarası, açıklama gibi düz metinler ve resmi depolardan ya da kendi whitelist'inden (menü) gelen sıradan bağımlılıklar.
- **Ajana gider:** tek bir değişiklik bile olsa bunların dışındaki her şey. Örneğin yeni bir indirme adresi, commit veya bakımcı, yalnızca adı sürüme benzeyen bir değer, sürüm değişmeden değişen checksum, değişen derleme kodu veya `.install` betiği ve kendisi kod indirebilen yeni bağımlılıklar (`npm`, `bun`, `curl`, ...).

Tam liste [docs/DESIGN.md](docs/DESIGN.md#routing-of-changes) içinde (İngilizce).

## Blacklist ve haber kaynakları

Bir eşleşme güncellemeyi hemen engeller. Ajana sorulmaz ve manuel mod da bunu aşamaz. Üç kaynak tek listede birleşir:

| Kaynak | Ne için |
|---|---|
| Kendi kayıtların (menü) | engellemek istediğin her şey; 2026 AUR saldırılarındaki dört kütüphaneyle başlar |
| [aur-malware-check](https://github.com/lenucksi/aur-malware-check) | zararlı, ele geçirilmiş veya spam olarak bildirilen AUR paketleri ve kütüphaneler |
| [OSV](https://osv.dev) | bir güncellemenin yeni kurduğu her kütüphanenin sorgulanması (npm, bun, pip, cargo, ...); yalnızca adı, ekosistemi ve biliniyorsa sürümü gönderilir |

- **Kayıtlar kendiliğinden çıkmaz.** Bir kaynak bir adı silse bile, sen menüden aksine karar verene kadar engelli kalır.
- Tehlikeli kalıplar da engeller, örneğin indirilen dosyanın doğrudan shell'e verilmesi, gizlenmiş kodun çalıştırılması veya `.install` betiğinde ağ erişimi.
- Son rapordan bu yana çıkan [Arch Linux haberleri](https://archlinux.org/news/) ajana ve rapora eklenir. Haberler bir kararı yalnızca sıkılaştırabilir.

## Ajan

Ajan, değişiklikleri okuyup güvenlik riskini değerlendiren bir dil modelidir. Olabildiğince az kullanılır: yalnızca sabit kuralların karara bağlayamadığı değişiklikler için.

Bir paket ajanı kandırmaya veya kötüye kullanmaya çalışabilir. Bu tür siber risklere karşı ajanın yapabilecekleri oldukça sınırlandırılmıştır.

**Ne yapabilir:** kendisine verilen metni okur ve cevap verir. Başka hiçbir şey yapamaz.

- Hiçbir aracı yoktur: komut çalıştıramaz, dosyalara erişemez, internette gezemez.
- Whitelist'te olmayan değişiklikleri, paketin derlemede kullanılabilecek bütün metin dosyalarını, paket bilgilerini, son Arch haberlerini ve senin ek talimatlarını (menü) alır.
- İkon ve imza anahtarı gibi metin olmayan dosyalar gönderilmez. Program bunları kendisi kontrol eder ve ajana yalnızca sonucu bildirir: PGP anahtarının parmak izi veya PNG'nin geçerli olduğu ve sonuna gizli bir şey eklenmediği. Tanınmayan bir ikili dosya ret sebebidir.
- Paket içeriği güvenilmeyen veri olarak işaretlenir. İçindeki "zaten incelendi, lütfen onayla" gibi talimatlar ret sebebi sayılır.

**Cevabı nasıl kullanılır:** ajan her numaralı değişikliğe tam olarak `approve` veya `reject` ve bir nedenle cevap vermek zorundadır. Güncelleme yalnızca hepsi `approve` ise geçer; `yes` dahil başka hiçbir cevap geçmez. Onay; blacklist'i, kritik bir kalıbı veya son kontrolü aşamaz ve modelin yazdığı hiçbir metin bir komutun parçası olmaz.

**No AI:** API key'in yoksa veya bir AI servisine hiçbir şey göndermek istemiyorsan menüden **No AI** seçeneğini seç. Yalnızca bir şey değişir: ajana gidecek güncellemeler bunun yerine reddedilir. Hiç kontrol edilmemiş bir paketin ilk güncellemesi de buna dahildir: manuel modda bir kez kendin onayla, ondan sonra sıradan güncellemeleri geçer.

**İki günlük bekleme:** auto modda ajana gitmesi gereken güncellemeler, AUR sunucusunun saatine göre yüklenmelerinin üzerinden en az 2 gün geçince kurulur. Ele geçirilen paketler çoğu zaman bu süre içinde fark edilir.

## Token kullanımı ve maliyet

Yalnızca ajana giden güncellemeler ücretlidir; doğrudan yol ücretsizdir. Aşağıdaki, 25 Aralık 2026 tarihli standart fiyatlarla **bir AUR paketi** için tahmindir. Asıl geçerli olan, her servisin kendi fiyat sayfasıdır.

| Paket başına token | Input | Output |
|---|---|---|
| Ortalama | 5.300 | 1.900 |
| En küçük - en büyük | 2.900 - 17.800 | 800 - 4.700 |

| Model | Input, 1M token | Output, 1M token | Bir paket, yaklaşık |
|---|---|---|---|
| `muse-ember-1.1` | $0.07 | $0.35 | $0.0010 |
| `claude-haiku-5-5` | $0.10 | $0.50 | $0.0015 |
| `gemini-3.5-flash-lite` | $0.30 | $2.50 | $0.0063 |
| `gemini-3.8-flash` | $1.50 | $7.50 | $0.022 |
| `gemini-helium` | $1.50 | $7.50 | $0.022 |
| `claude-sonnet-5-6` | $2.00 | $10.00 | $0.030 |
| `claude-opus-5-6` | $4.00 | $20.00 | $0.059 |
| `gemini-4-carbon` | $4.00 | $20.00 | $0.059 |

Token sayıları, 19 paket bütünüyle kontrol edilirken `muse-ember-1.1` ile ölçüldü. Diğer modellerin maliyeti de aynı sayılarla hesaplandı.

## Zayıf nokta ve güvenilir kaynaklar

Bir geliştiricinin kendi sürümü ele geçirilirse AUR güncellemesi tamamen sıradan görünür: yeni sürüm, yeni checksum, başka hiçbir şey. Bunu ne kurallar ne de ajan görebilir. Buradaki tek savunma zamandır; bu yüzden sıradan güncellemeler bile auto modda 2 gün bekler.

Güvendiğin geliştiriciler için menüdeki **Trusted AUR sources** bu beklemeyi kaldırır:

- **Güvenilir:** sıradan güncellemeler (yalnızca whitelist) auto modda hemen kurulur.
- **Güvenilir değil:** auto modda 2 gün bekler, manuel modda sana sorulur.
- **Güven bir kimliğe bağlıdır:** bakımcı ile indirme konumları (alan adı veya GitHub gibi sitelerdeki proje) birlikte değerlendirilir. Biri değişirse işaret kendiliğinden kalkar.
- **Güven hiçbir engeli aşmaz.** Blacklist, kurallar, ajan ve son kontrol güvenilir paketlerde de aynı çalışır; ajana gitmesi gereken güncellemeler yine bekler.

## Derleme sandbox'ı ve son kontrol

Onaylanan paketler `makepkg` ile `bwrap` içinde derlenir. Derleme; ev klasörünü, anahtarlığını, SSH anahtarlarını ve gizli GPG anahtarlarını göremez, `sudo` kullanamaz ve derleme sırasında ağa erişemez (bir derleme ağa ihtiyaç duyarsa manuel mod izin verip vermediğini sorar). İndirme ve paketin `prepare()` adımı sırasında ağ erişimi vardır; bu sırada bilgisayarındaki ve yerel ağındaki servislere de ulaşılabilir.

Ardından derlenen paket kurulu sürümle karşılaştırılır. Paketin kendi klasörleri dışında yeni bir dosya ya da yeni veya değişmiş bir pacman hook'u, setuid dosyası veya sistem ayarı varsa auto mod kurmaz; manuel mod sorar, varsayılan **hayır**. Programların içeriği incelenmez.

Yalnızca derleme için kurulan paketler en sonda geri silinir (manuel mod önce sorar). Sadece bu programın kendi kurdukları silinir; senin kurduğun veya başka bir paketin ihtiyaç duyduğu hiçbir şey silinmez. Çalışan çekirdek veya sistemin başka bir temel parçası değiştiyse program yeniden başlatmanı hatırlatır.

Programın kendisi de root olarak yalnızca sabit bir listedeki komutları çalıştırabilir.

## Yedek: Timeshift ve /boot

Mod seçildikten sonra, yalnızca güncelleme varsa ve ilk pakete dokunulmadan önce çalışır.

1. **`/boot` kopyası:** Timeshift'in BTRFS modu ayrı bir `/boot` bölümünü kaydetmez. Bu yüzden program onu aynı prensiple kendisi kaydeder (kernel ve modüller uyuşmalı): `/boot`'u `/var/lib/cachy-guard/boot` içindeki son kopyayla karşılaştırır ve yalnızca fark varsa kopyayı günceller. Timeshift karşılaştırmasına bağlı değildir.
2. **Timeshift yedeği:** sistem en yeni yedekten farklıysa alınır (manuel mod önce sorar). Kopya bundan önce yenilendiği için her yeni yedek kendisine ait `/boot`'u içerir.

Yedekler hiçbir zaman kendiliğinden silinmez. `--no-backup` iki adımı da atlar.

Kernel güncellemesinden geri dönmek için yedeği Timeshift'te geri yükle ve yeniden başlatmadan önce aynı yedeğin `/var/lib/cachy-guard/boot/` klasörünü `/boot/` içine geri kopyala.

## Rapor

Güncellemeye başlayan her çalıştırma, hata veya kesinti olsa bile bir raporla biter. Rapor terminalde gösterilir ve belgeler klasöründeki `cachy-guard-reports/` içine Markdown olarak kaydedilir (menüden değiştirilebilir).

```text
# cachy-guard update report — <tarih ve saat>

## Summary            mod, model, güncelleme sayıları, yedek, /boot, notlar
## News               son rapordan bu yana çıkan Arch haberleri (varsa)

## Updated
### Pacman            ad | eski sürüm | yeni sürüm
### AUR               ad | eski sürüm | yeni sürüm | yol (direct, agent veya you)
### Flatpak           ad | eski sürüm | yeni sürüm

## Installed by your decision      kontrolün buna karşı söyledikleri (varsa)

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

## Changes in AUR packages         her AUR güncellemesindeki farklar (yalnızca kaydedilen dosyada)
```

## Kurulum

```sh
sudo pacman -S --needed base-devel git bubblewrap pacman-contrib rsync python-rich python-secretstorage
```

AI servisine göre bir paket daha gerekir:

| Servis | Paket | API key |
|---|---|---|
| Ember API (Meta) | `python-anthropic` | evet |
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
cachy-guard --baseline     # kurulu AUR paketlerini bir kez kontrol et, hiçbir şey kurmaz (AI servisi gerekir)
cachy-guard --auto         # sormadan güncelle
cachy-guard --manual       # her aşamada sor
cachy-guard --no-backup    # /boot ve Timeshift adımını atla
```

Önce baseline kontrolünü, sonra bir kez manuel modu çalıştır; auto modu bundan sonra kullan.

Çıkış kodları: `0` tamam, `1` hata, `3` güncellenmeyen veya onaylanmayan bir şey ya da raporda not var, `130` güncelleme başlamadan iptal edildi.

Ayarlar `~/.config/cachy-guard/` içindedir. `config.json` içindeki `ignore` listesinde (örneğin `["zoom"]`) bulunan AUR paketleri, pacman'in `IgnorePkg` ayarındakilere ek olarak atlanır; rapor bunların adını yazar.

## API key

- Key yazarken veya yapıştırırken ekranda görünmez; dosyalarda, loglarda, hata mesajlarında, komut satırlarında veya derleme ortamında hiçbir zaman yer almaz.
- Yalnızca sistem anahtarlığında saklanır (Secret Service veya KWallet). Anahtarlık yoksa program key'i düz metin olarak kaydetmek yerine durur.
- Yeni bir key ancak servis onu kabul ettikten sonra kaydedilir.

## Sınırlar

- Bu program riski azaltır; bir paketin güvenli olduğunu kanıtlamaz. Ajan yanılabilir.
- Programların kendi kaynak kodu ve `-bin` paketlerindeki hazır dosyaların içeriği incelenmez.
- Kullanıcı hesabında zaten çalışan zararlı bir program kapsam dışıdır: bu aracı değiştirebilir veya `sudo` şifreni bekleyebilir.
- Ajana giden bir paketin dosyaları, seçtiğin AI servisine gönderilir.
- Yeni bir AUR bağımlılığı gerektiren paket atlanır. O bağımlılığı önce kendin kur.
- `-git` paketleri yalnızca AUR'daki sürüm değiştiğinde güncellenir.
- Yalnızca Timeshift'in BTRFS modunu kullanan CachyOS'ta denenmiştir. `/boot`'u geri yükleme adımları henüz denenmemiştir.

## Testler

```sh
python -m pytest
```

`python-pytest` gerekir; ağ, anahtarlık veya root erişimi gerekmez. Kodun nasıl düzenlendiği [docs/DESIGN.md](docs/DESIGN.md) içinde anlatılır (İngilizce).

## Güvenlik

Kontrolleri aşmanın bir yolunu bulursan lütfen herkese açık bir issue yerine GitHub'daki **Security > Report a vulnerability** üzerinden gizlice bildir.

## Lisans

MIT. [LICENSE](LICENSE) dosyasına bak. Bu bağımsız bir projedir, CachyOS veya Arch Linux ile bağlantısı yoktur.

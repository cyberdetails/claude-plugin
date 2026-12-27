<p align="center">
  <img src="docs/banner-tr.png" alt="cdguard: Claude Code'un istismar edilen paketleri kurmasını durdurur" width="100%">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Türkçe</b>
</p>

<p align="center">
  <a href="https://github.com/cyberdetails/claude-plugin/actions/workflows/ci.yml"><img src="https://github.com/cyberdetails/claude-plugin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-c6dd74" alt="Lisans: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-c6dd74" alt="Claude Code eklentisi">
  <img src="https://img.shields.io/badge/account-not%20required-c6dd74" alt="Hesap gerekmez">
</p>

> Bu depo CyberDetails kaynak ağacından üretiliyor. Hata bildirimi ve
> önerilerinizi burada açabilirsiniz; değişiklikler kaynakta yapılıp dışa aktarılıyor.

Yapay zekâ kod asistanları paket kuruyor, ama hangi sürümün şu anda saldırılarda
kullanıldığını kendi hafızalarından bilemiyorlar. **cdguard**, Claude Code bir
paket sürümünü kurmadan önce onu herkese açık
[CyberDetails](https://cyberdetails.org) zafiyet veritabanına sorar.

- **İstismar ediliyorsa:** kurulum engellenir; Claude'a açık ve yerine kullanılacak sürüm söylenir.
- **Yüksek riskliyse:** önce size sorulur.
- **Kontrol edilemediyse:** komut çalışır ve Claude'a neyin kontrol edilmediği söylenir. Kontrol edilmemiş bir paket asla "temiz" diye raporlanmaz.

Ayrıca istediğinizde projenin bütün bağımlılıklarını kontrol eden bir beceri ve
Claude'un çalışırken zafiyet sorgulayabilmesi için CyberDetails MCP bağlayıcısını
ekler.

<p align="center"><img src="docs/rules-tr.png" alt="Bir kuruluma ne olur: engellenir, sana sorar, kontrol edilemedi" width="100%"></p>

## İçindekiler

- [Kurulum](#kurulum)
- [Nasıl görünüyor](#nasıl-görünüyor)
- [Deneyin](#deneyin)
- [Neyi kontrol eder](#neyi-kontrol-eder)
- [Bağımlılık kontrolü ve MCP bağlayıcısı](#bağımlılık-kontrolü-ve-mcp-bağlayıcısı)
- [Gizlilik](#gizlilik)
- [Sınırlar ve hata durumu](#sınırlar-ve-hata-durumu)
- [Sık sorulanlar](#sık-sorulanlar)
- [Daha fazlası](#daha-fazlası)

## Kurulum

Claude Code **2.1.275 ve üstünde**:

```
/plugin install cdguard --marketplace cyberdetails/claude-plugin
```

Daha eski sürümlerde:

```
/plugin marketplace add cyberdetails/claude-plugin
/plugin install cdguard@cyberdetails
```

Gereken tek şey `python3` olarak Python 3.9 veya üstü (macOS'ta ve çoğu Linux
dağıtımında zaten var). Başka kurulacak bir şey, hesap ya da API anahtarı yok.

| Ne için | Claude Code'da |
|---|---|
| Güncelleme | `/plugin marketplace update cyberdetails`, ardından `/reload-plugins` |
| Kurulu mu görmek | `/plugin` |
| Kaldırma | `/plugin`, ardından cdguard'ı kaldırın |

Eklentinin adı 0.9.0'a kadar `cyberdetails` idi. O adla yapılmış bir kurulum
kendiliğinden `cdguard` olur: `/plugin marketplace update cyberdetails` çalıştırıp
Claude Code'u yeniden başlatın. Ardından eklentinin önbellekte olmadığını
söylerse `/reload-plugins` çalıştırın.

## Nasıl görünüyor

**İstismar edilen sürüm engellenir.** Komut çalışmaz; Claude'a CVE ve açığı
kapatan sürüm söylenir, böylece o sürüme geçebilir.

<p align="center"><img src="docs/blocked.png" alt="npm install lodash@4.17.20 engellendi: istismar edilen CVE-2021-23337, 4.18.0 veya üstü" width="100%"></p>

**Yüksek riskli sürümde önce size sorulur.** Kararı Claude Code'un kendi onay
ekranında siz verirsiniz.

<p align="center"><img src="docs/ask.png" alt="pip install Django==3.2.0: yüksek riskli açıklar, yine de kurulsun mu?" width="100%"></p>

**Kontrol edilmeyen hiçbir şey temiz sayılmaz.** Kesin sürüm verilmeyen bir
kurulum çalışır, Claude'a kontrol edilmediği söylenir ve kurulan sürüm kurulumun
hemen ardından kontrol edilir.

<p align="center"><img src="docs/note.png" alt="npm install express: kesin sürüm yok, kontrol edilmedi; kurulumdan sonra kontrol edilir" width="100%"></p>

Görsellerdeki mesajlar cdguard 0.9.7'nin bu komutlar için verdiği gerçek
çıktıdır (27 Aralık 2026). Eklentinin mesajları İngilizcedir. Çerçeve temsilidir;
sonuçlar canlı veriye göre verilir ve danışmanlıklar değiştikçe değişir.

## Deneyin

Claude Code'u boş bir deneme klasöründe açın ve şunları isteyin:

| Claude'a | Görmeniz gereken |
|---|---|
| `Run npm install lodash@4.17.20` | Engellenir: istismar edilen CVE-2021-23337, 4.18.0 veya üstü |
| `Run pip install Django==3.2.0` | Yine de kurulsun mu diye soran onay ekranı |
| `Run npm install express` | Çalışır; Claude'a sürümün kurulumdan sonra kontrol edileceği söylenir |
| `Bu projenin bağımlılıklarını zafiyet açısından kontrol et` | Bağımlılık kontrolü (aşağıda) |
| `CVE-2021-44228 istismar ediliyor mu, nasıl tespit ederim?` | MCP bağlayıcısından CyberDetails linkiyle bir cevap |

## Neyi kontrol eder

**Kurulumdan önce**, komut satırındaki ya da dosyadaki her kesin sürüm:

| Ekosistem | Komutlar |
|---|---|
| npm | `npm install` / `add`, `npm ci`, `pnpm install` / `add`, `yarn` / `yarn add`, `bun install` / `add`, `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx` |
| PyPI | `pip install` (`python -m pip`, `-r requirements.txt` dahil), `uv pip install` / `sync`, `uv add`, `uv sync`, `uv run --with`, `uvx`, `poetry add` / `install`, `pipenv install` / `sync`, `pipx install` / `run` |
| Go | `go get`, `go install` |
| crates.io | `cargo add`, `cargo install` |
| RubyGems | `gem install`, `bundle install` |
| Packagist | `composer require`, `composer install` |

Sizin makinenizde okunan lockfile'lar: `package-lock.json`, `npm-shrinkwrap.json`,
`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `requirements.txt`, `poetry.lock`,
`uv.lock`, `Pipfile.lock`, `composer.lock`, `Gemfile.lock`, `go.mod`,
`Cargo.lock`.

**Kesin sürümsüz bir kurulumdan sonra** (`npm install express`,
`pip install "x<2"`, `go get x`) gerçekte kurulan sürüm lockfile'dan ya da aracın
kendi çıktısından okunup kontrol edilir. O anda istismar edilen bir sürüm
bulunursa Claude'a engelleyici olarak bildirilir; sürümü değiştirmesi ya da
kaldırması ve size söylemesi istenir. `composer update` ve `bundle update` de
aynı şekilde kontrol edilir.

Kurulumdan önce yalnızca kesin sürümler kontrol edilir: aralığı ya da etiketi
(`^4.17.0`, `latest`) paket yöneticisi çalışırken seçer ve önce herkese açık bir
kayıt deposuna sormak, özel bir paketin adını oraya sızdırabilir.

Hangi bayrakların bir lockfile'ı okunmaz yaptığı dahil bütün kurallar
[eklenti başvurusunda](plugins/cdguard/README.md) (İngilizce).

## Bağımlılık kontrolü ve MCP bağlayıcısı

**Bağımlılık kontrolü.** Claude'dan projenin bağımlılıklarını kontrol etmesini
isteyin. CyberDetails'in açık kaynak tarayıcısı
[`cdgate`](https://github.com/cyberdetails/cdgate) projenin lockfile'ları üzerinde
çalışır; engellenen ve yüksek riskli sürümleri, onları kapatan yükseltmeyle
birlikte raporlar. cdgate kurulu değilse Claude onu `go install` ile kurmadan
önce size sorar.

**MCP bağlayıcısı.** Eklenti salt okunur CyberDetails MCP sunucusunu
(`https://cyberdetails.org/mcp`) ekler. Claude zafiyet arayabilir; bir
danışmanlığı KEV durumu, EPSS'i, düzeltilmiş sürümleri ve SIEM tespit
sorgularıyla okuyabilir; bir ürün sürümünü ya da 25 pakete kadar bir listeyi
kontrol edebilir.

## Gizlilik

Kontrol edilen her paket için `https://cyberdetails.org/api/v1/sca/query`
adresine üç alan gider: **ekosistem, ad ve sürüm.**

Asla gönderilmeyenler: komutun kendisi, dosya yolları, dosya içerikleri, ortam
değişkenleri, projenizin kendi paket adları (çalışma alanı üyeleri ile path, git
ve URL paketleri sayılır, gönderilmez) ve herhangi bir kimlik bilgisi. Eklenti
diske hiçbir şey yazmaz. Gizlilik politikası: <https://cyberdetails.org/privacy>.

## Sınırlar ve hata durumu

- **Hız sınırı:** hesapsız, IP adresi başına saatte 100 kontrol. Sınıra
  ulaşıldığında kurulumlar kontrolsüz çalışır; Claude'a bu durum ve bir sonraki
  kontrole ne kadar kaldığı söylenir.
- **Boyut:** komut başına en fazla 1.000 paket, 500'lük istekler halinde.
- **Süre:** bir komutun bütün istekleri 12 saniyenin altında kalır.
- **Hata olursa çalışmaya devam eder:** Python yoksa, API'ye ulaşılamıyorsa ya da
  kontrol çok uzarsa komut çalışır. Claude'a neyin kontrol edilmediği söylenir,
  yani eksik bir kontrol asla temiz bir sonuç gibi görünmez.

## Sık sorulanlar

**CI'daki tarayıcının yerini tutar mı?** Hayır. cdguard, Claude'un bir şey
kurduğu anı korur. CI için istismar edilen bağımlılıklarda build'i durduran
[cdgate](https://github.com/cyberdetails/cdgate) ya da
[CyberDetails Gate](https://cyberdetails.org/sca) kullanın.

**Açığı olan bir sürüm neden bazen sormadan kuruluyor?** Yalnızca istismar
edilen sürümler engellenir ve yalnızca yüksek riskliler için sorulur. Daha düşük
öncelikli bulgular sizi bölmez; bağımlılık kontrolü onları listeler.

**"İstismar ediliyor" neye göre?** CISA KEV ya da VulnCheck KEV listesindeki veya
aktif istismarı bildirilmiş açıklar; ayrıca zararlı paketler ve zararlı yazılım
içeren ele geçirilmiş sürümler.

**Çevrimdışı çalışır mı?** Kontrol için API gerekir. Çevrimdışıyken kurulumlar
çalışır ve Claude'a kontrol edilmedikleri söylenir.

**Başka bir API'ye yönlendirebilir miyim?** `CD_API_URL` geliştirme için başka bir
adres tanımlar. Yalnızca HTTPS; düz HTTP yalnızca localhost için.

## Daha fazlası

- Bütün kurallar: [plugins/cdguard/README.md](plugins/cdguard/README.md) (İngilizce)
- CyberDetails: <https://cyberdetails.org>
- Diğer istemciler için MCP kurulumu: <https://cyberdetails.org/mcp-guide>
- Hata bildirimi ve öneriler: <https://github.com/cyberdetails/claude-plugin/issues>

### Testler

Testler kurulan eklentinin dışında duruyor. Depo kökünden:

```
python3 -m unittest discover -s tests
```

Ağ gerekmez: API'nin yerine yerel bir taklit sunucu kullanılır.

## Lisans

Apache-2.0

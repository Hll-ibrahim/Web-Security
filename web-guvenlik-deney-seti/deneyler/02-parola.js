// DENEY 2 · Parola saklama: düz metin → hızlı hash → tuzlu ve yavaş hash (scrypt)
// Çalıştırma:  npm run d2
// İlgili slayt: 9

const crypto = require('crypto');
const y = require('../ortak/yazdir');

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const SCRYPT = { N: 16384, r: 8, p: 1 }; // uygulama/app.js ile aynı ayar

function scryptHashle(parola) {
  const tuz = crypto.randomBytes(16);
  const ozet = crypto.scryptSync(parola, tuz, 64, SCRYPT);
  return `scrypt$${tuz.toString('hex')}$${ozet.toString('hex')}`;
}
function scryptDogrula(parola, kayit) {
  const [, tuzHex, ozetHex] = kayit.split('$');
  const beklenen = Buffer.from(ozetHex, 'hex');
  const hesaplanan = crypto.scryptSync(parola, Buffer.from(tuzHex, 'hex'), 64, SCRYPT);
  return crypto.timingSafeEqual(beklenen, hesaplanan);
}

y.baslik(2, 'Parola saklama');

const kullanicilar = [
  { ad: 'ogrenci01', parola: 'Konya42!' },
  { ad: 'ogrenci02', parola: '123456' },
  { ad: 'ogrenci03', parola: '123456' }, // ogrenci02 ile aynı parola
];

// 1) Düz metin
y.adim('Yöntem 1: Parolayı düz metin saklamak');
kullanicilar.forEach((k) => y.satir(k.ad, k.parola));
y.basarisiz('Veritabanı sızarsa tüm parolalar anında okunur.');

// 2) Tuzsuz SHA-256
y.adim('Yöntem 2: Tuzsuz SHA-256');
kullanicilar.forEach((k) => y.satir(k.ad, y.hexParca(sha256(k.parola), 48)));
y.gozlem('ogrenci02 ve ogrenci03 için özet AYNI. Saldırgan aynı parolayı kullananları hemen görür.');

// Sözlük saldırısı: sızan tuzsuz özetleri, sık kullanılan parolalarla karşılaştır
const sozluk = ['123456', 'password', 'qwerty', '111111', 'abc123', 'iloveyou', 'galatasaray', 'fenerbahce', 'besiktas',
  'konya42', 'Konya42!', 'sifre123', 'admin', 'letmein', '000000', 'ankara06', 'istanbul34', 'parola', 'yemekhane', 'ogrenci'];
y.adim(`Sözlük saldırısı: ${sozluk.length} kelimelik listeyle tuzsuz SHA-256 özetlerini kır`);
let t0 = process.hrtime.bigint();
const tablo = new Map(sozluk.map((p) => [sha256(p), p])); // önceden hesaplanmış tablo (rainbow table'ın basit hâli)
const kirilan = kullanicilar.map((k) => tablo.get(sha256(k.parola))).filter(Boolean);
let sure = Number(process.hrtime.bigint() - t0) / 1e6;
y.satir('Kırılan parola sayısı', `${kirilan.length} / ${kullanicilar.length}  →  ${kirilan.join(', ')}`);
y.satir('Geçen süre', `${sure.toFixed(2)} ms`);

// Hız ölçümü
y.adim('Hız ölçümü: saniyede kaç tahmin?');
const DENEME = 200000;
t0 = process.hrtime.bigint();
for (let i = 0; i < DENEME; i++) sha256('deneme' + i);
const shaSn = DENEME / (Number(process.hrtime.bigint() - t0) / 1e9);
t0 = process.hrtime.bigint();
for (let i = 0; i < 10; i++) crypto.scryptSync('deneme' + i, 'tuz', 64, SCRYPT);
const scryptSn = 10 / (Number(process.hrtime.bigint() - t0) / 1e9);
y.satir('SHA-256 (bu bilgisayar, tek çekirdek)', `${Math.round(shaSn).toLocaleString('tr-TR')} tahmin/sn`);
y.satir('scrypt  (bu bilgisayar, tek çekirdek)', `${Math.round(scryptSn).toLocaleString('tr-TR')} tahmin/sn`);
y.satir('Oran', `scrypt yaklaşık ${Math.round(shaSn / scryptSn).toLocaleString('tr-TR')} kat daha yavaş`);
y.gozlem('Kullanıcı için 1 girişte birkaç milisaniye fark etmez; milyarlarca tahmin yapan saldırgan için büyük fark eder. Bir GPU saniyede milyarlarca SHA-256 dener.');

// 3) scrypt
y.adim('Yöntem 3: Tuzlu ve yavaş hash (scrypt) – demo uygulamasının kullandığı yöntem');
const kayitlar = kullanicilar.map((k) => ({ ad: k.ad, kayit: scryptHashle(k.parola) }));
kayitlar.forEach((k) => y.satir(k.ad, y.hexParca(k.kayit, 70)));
y.gozlem('ogrenci02 ve ogrenci03 artık farklı görünüyor: her kullanıcının kendi rastgele TUZU var.');
y.gozlem('Kayıt biçimi:  algoritma $ tuz $ özet.  Parolanın kendisi hiçbir yerde yok.');

y.adim('Giriş sırasında doğrulama');
y.satir('Doğru parola (Konya42!)', scryptDogrula('Konya42!', kayitlar[0].kayit) ? y.renk.yesil('kabul') : y.renk.kirmizi('red'));
y.satir('Yanlış parola (konya42!)', scryptDogrula('konya42!', kayitlar[0].kayit) ? y.renk.yesil('kabul') : y.renk.kirmizi('red'));
y.gozlem('Sunucu parolayı "çözmez"; girilen parolayı aynı tuzla tekrar hash\'ler ve sonucu karşılaştırır.');
y.gozlem('timingSafeEqual: karşılaştırma süresi, kaçıncı baytta fark olduğunu ele vermez.');

y.sorular([
  'Tuz gizli bir değer mi? Neden veritabanında özetin hemen yanında açıkça duruyor?',
  'OWASP sıralaması Argon2id → scrypt → bcrypt şeklindedir. "Maliyet faktörü" neden ayarlanabilir olmalı?',
  'Kendi projenizin kullanıcı tablosunda parola sütunu hangi yöntemle saklanıyor?',
]);

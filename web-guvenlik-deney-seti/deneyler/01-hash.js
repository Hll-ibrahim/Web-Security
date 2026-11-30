// DENEY 1 · Hash fonksiyonu: verinin tek yönlü parmak izi
// Çalıştırma:  npm run d1            (isteğe bağlı:  npm run d1 -- "kendi metniniz")
// İlgili slaytlar: 5, 8

const crypto = require('crypto');
const y = require('../ortak/yazdir');

const sha256 = (veri) => crypto.createHash('sha256').update(veri).digest('hex');

// İki özet arasında kaç bitin farklı olduğunu sayar (çığ etkisini ölçmek için)
function farkliBit(hexA, hexB) {
  const a = Buffer.from(hexA, 'hex');
  const b = Buffer.from(hexB, 'hex');
  let fark = 0;
  for (let i = 0; i < a.length; i++) {
    let x = a[i] ^ b[i];
    while (x) { fark += x & 1; x >>= 1; }
  }
  return fark;
}

y.baslik(1, 'Hash fonksiyonu (SHA-256)');

// 1) Deterministik: aynı girdi → aynı çıktı
y.adim('Aynı girdi her zaman aynı özeti verir (deterministik)');
const girdi = process.argv[2] || 'merhaba';
y.satir(`SHA-256("${girdi}")`, sha256(girdi));
y.satir(`SHA-256("${girdi}") tekrar`, sha256(girdi));
y.gozlem('İki satır birebir aynı. Hash rastgele değildir.');

// 2) Çığ etkisi: tek harf değişince çıktının yaklaşık yarısı değişir
y.adim('Tek harfi değiştirelim: çığ etkisi');
const a = 'merhaba';
const b = 'Merhaba';
const ha = sha256(a);
const hb = sha256(b);
y.satir(`SHA-256("${a}")`, ha);
y.satir(`SHA-256("${b}")`, hb);
const fark = farkliBit(ha, hb);
y.satir('Farklı bit sayısı', `${fark} / 256  (%${((fark / 256) * 100).toFixed(1)})`);
y.gozlem('Girdide 1 harf değişti, çıktıdaki bitlerin yaklaşık yarısı değişti. Benzer girdiler benzer özet vermez.');

// 3) Sabit uzunluk
y.adim('Girdi ne kadar büyük olursa olsun özet hep 256 bit (64 hex karakter)');
const birBayt = 'a';
const birMB = Buffer.alloc(1024 * 1024, 'a');
y.satir('1 bayt girdi', sha256(birBayt));
y.satir('1 MB girdi', sha256(birMB));
y.gozlem('İki özetin uzunluğu da 64 karakter. Hash veriyi "saklamaz", yalnızca parmak izini çıkarır.');

// 4) Bütünlük denetimi: indirilen dosya senaryosu
y.adim('Bütünlük: dosyanın tek baytı değişirse özet tutmaz');
const orijinal = Buffer.from('yemekhane-kurulum-v1.0.zip içeriği... (örnek veri)');
const yayinlananOzet = sha256(orijinal);
const bozuk = Buffer.from(orijinal);
bozuk[10] ^= 0x01; // tek bir bitini çevir: yolda bozulma ya da kötü niyetli değişiklik
y.satir('Sitede yayınlanan özet', yayinlananOzet);
y.satir('İndirilen dosyanın özeti', sha256(bozuk));
if (sha256(bozuk) !== yayinlananOzet) y.basarisiz('Özetler eşleşmiyor: dosya değiştirilmiş, kurmayın!');
y.gozlem('Linux ISO kalıplarının yanında yayınlanan SHA-256 değerleri tam olarak bunun için vardır.');

// 5) Algoritma karşılaştırması
y.adim('Algoritmalar ve uzunlukları');
for (const alg of ['md5', 'sha1', 'sha256', 'sha512']) {
  const ozet = crypto.createHash(alg).update(a).digest('hex');
  const durum = alg === 'md5' || alg === 'sha1' ? y.renk.kirmizi('KIRIK – imza/sertifikada kullanmayın') : y.renk.yesil('güvenli');
  y.satir(`${alg.toUpperCase()} (${ozet.length * 4} bit)`, `${y.hexParca(ozet, 40)}  ${durum}`);
}
y.gozlem('MD5 ve SHA-1 için aynı özeti veren iki farklı dosya üretilebildi (SHAttered, 2017).');

y.sorular([
  'Hash bir şifreleme midir? Özetten "merhaba" kelimesini geri elde edebilir miyiz?',
  'Aynı girdi hep aynı özeti veriyorsa, parolaları doğrudan SHA-256 ile saklamak neden tehlikelidir? (İpucu: Deney 2)',
  'Git commit kimliği neden bir hash değeridir?',
]);

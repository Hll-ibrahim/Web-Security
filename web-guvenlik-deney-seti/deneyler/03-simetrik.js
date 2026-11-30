// DENEY 3 · Simetrik şifreleme: AES-256-GCM ve ECB modunun zayıflığı
// Çalıştırma:  npm run d3
// İlgili slayt: 6

const crypto = require('crypto');
const y = require('../ortak/yazdir');

y.baslik(3, 'Simetrik şifreleme (AES)');

const anahtar = crypto.randomBytes(32); // 256 bit gizli anahtar: iki taraf da AYNI anahtara sahip olmalı
const mesaj = 'ogrenci01 yemek kartı bakiyesi: 500 TL';

function sifrele(metin, key) {
  const iv = crypto.randomBytes(12); // her şifrelemede yeni, tekrar kullanılmamalı
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const sifreli = Buffer.concat([c.update(metin, 'utf8'), c.final()]);
  return { iv, sifreli, etiket: c.getAuthTag() };
}
function coz({ iv, sifreli, etiket }, key) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(etiket);
  return Buffer.concat([d.update(sifreli), d.final()]).toString('utf8');
}

// 1) Şifrele ve çöz
y.adim('AES-256-GCM ile şifrele, aynı anahtarla çöz');
const paket = sifrele(mesaj, anahtar);
y.satir('Açık metin', mesaj);
y.satir('Anahtar (256 bit)', y.hexParca(anahtar.toString('hex')));
y.satir('IV / nonce (96 bit)', paket.iv.toString('hex'));
y.satir('Şifreli metin', paket.sifreli.toString('hex'));
y.satir('Kimlik doğrulama etiketi', paket.etiket.toString('hex'));
y.satir('Çözülen metin', coz(paket, anahtar));
y.basarili('Aynı anahtar kilitledi ve açtı.');

// 2) Aynı mesaj iki kez
y.adim('Aynı mesajı ikinci kez şifrele');
y.satir('2. şifreli metin', sifrele(mesaj, anahtar).sifreli.toString('hex'));
y.gozlem('IV her seferinde rastgele olduğu için aynı mesaj farklı şifreli metin verdi. Dinleyen kişi "aynı mesaj tekrar gitti" diyemez.');

// 3) Bütünlük: şifreli metinde tek bit değişirse
y.adim('Saldırgan şifreli metnin tek bitini değiştirirse (bütünlük)');
const bozuk = { ...paket, sifreli: Buffer.from(paket.sifreli) };
bozuk.sifreli[bozuk.sifreli.length - 4] ^= 0x01;
try {
  coz(bozuk, anahtar);
  y.basarisiz('Değişiklik fark edilmedi!');
} catch (e) {
  y.basarili(`Çözme reddedildi: "${e.message}"`);
}
y.gozlem('GCM bir AEAD moddur: şifreleme ve bütünlük kontrolü tek adımda yapılır.');

// 4) Yanlış anahtar
y.adim('Yanlış anahtarla çözmeyi dene');
try {
  coz(paket, crypto.randomBytes(32));
  y.basarisiz('Yanlış anahtarla çözüldü!');
} catch (e) {
  y.basarili(`Çözülemedi: "${e.message}"`);
}

// 5) ECB modu: aynı blok → aynı şifreli blok
y.adim('Neden ECB kullanılmaz? Aynı 16 baytlık blokları şifreleyelim');
const blok = 'BAKIYE=500TL....'; // tam 16 bayt
const tekrarli = blok.repeat(4);
const k128 = crypto.randomBytes(16);
const ecb = crypto.createCipheriv('aes-128-ecb', k128, null);
ecb.setAutoPadding(false);
const ecbCikti = Buffer.concat([ecb.update(tekrarli), ecb.final()]).toString('hex').match(/.{32}/g);
const cbc = crypto.createCipheriv('aes-128-cbc', k128, crypto.randomBytes(16));
cbc.setAutoPadding(false);
const cbcCikti = Buffer.concat([cbc.update(tekrarli), cbc.final()]).toString('hex').match(/.{32}/g);
ecbCikti.forEach((b, i) => y.satir(`ECB blok ${i + 1}`, y.renk.kirmizi(b)));
cbcCikti.forEach((b, i) => y.satir(`CBC blok ${i + 1}`, y.renk.yesil(b)));
y.gozlem('ECB\'de 4 blok birebir aynı: veri şifreli olsa bile desen görünür ("ECB penguen" görseli). Zincirleme modlarda bloklar farklı.');

y.sorular([
  'Bu deneyde anahtarı aynı program içinde ürettik. Konya\'daki sunucu ile tarayıcınız bu anahtarı dinlenen bir ağda nasıl paylaşır? (İpucu: Deney 4)',
  'IV gizli mi olmalı, yoksa her seferinde farklı mı olmalı?',
  'TLS 1.3\'te hangi iki simetrik şifre kullanılır?',
]);

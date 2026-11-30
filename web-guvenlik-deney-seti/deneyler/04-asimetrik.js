// DENEY 4 · Asimetrik kriptografi: anahtar anlaşması (X25519), dijital imza (Ed25519), RSA şifreleme
// Çalıştırma:  npm run d4
// İlgili slaytlar: 7, 10, 13

const crypto = require('crypto');
const y = require('../ortak/yazdir');

y.baslik(4, 'Asimetrik kriptografi');

// 1) Anahtar anlaşması: Diffie–Hellman (X25519) – TLS 1.3 el sıkışmasının kalbi
y.adim('Anahtar anlaşması (ECDHE, X25519): tarayıcı ve sunucu, ortak sırrı hiç göndermeden hesaplar');
const tarayici = crypto.generateKeyPairSync('x25519');
const sunucu = crypto.generateKeyPairSync('x25519');
const acikHex = (k) => k.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
y.satir('Tarayıcının AÇIK değeri', acikHex(tarayici.publicKey) + y.renk.soluk('  (ağdan gider)'));
y.satir('Sunucunun AÇIK değeri', acikHex(sunucu.publicKey) + y.renk.soluk('  (ağdan gider)'));
const sirT = crypto.diffieHellman({ privateKey: tarayici.privateKey, publicKey: sunucu.publicKey });
const sirS = crypto.diffieHellman({ privateKey: sunucu.privateKey, publicKey: tarayici.publicKey });
y.satir('Tarayıcının hesapladığı sır', sirT.toString('hex'));
y.satir('Sunucunun hesapladığı sır', sirS.toString('hex'));
sirT.equals(sirS) ? y.basarili('İki taraf AYNI sırrı buldu.') : y.basarisiz('Sırlar farklı!');
const dinleyen = crypto.generateKeyPairSync('x25519'); // ağı dinleyen saldırgan yalnız açık değerleri görür
const sirD = crypto.diffieHellman({ privateKey: dinleyen.privateKey, publicKey: sunucu.publicKey });
y.satir('Dinleyenin denediği sır', sirD.toString('hex'));
y.gozlem('Ağdan sadece açık değerler geçti. Dinleyen kişi ortak sırrı hesaplayamaz. Bu sırdan AES anahtarı türetilir (Deney 3\'ün "anahtar dağıtım problemi" böyle çözülür).');

// 2) Dijital imza (Ed25519)
y.adim('Dijital imza (Ed25519): özel anahtarla imzala, açık anahtarla herkes doğrulasın');
const ca = crypto.generateKeyPairSync('ed25519');
const belge = 'Bu açık anahtar yemekhane.example.com alan adına aittir.';
const imza = crypto.sign(null, Buffer.from(belge), ca.privateKey);
y.satir('Belge', belge);
y.satir('İmza (64 bayt)', y.hexParca(imza.toString('hex')));
const dogrula = (metin, anahtar) => crypto.verify(null, Buffer.from(metin), anahtar, imza);
y.satir('Orijinal belge', dogrula(belge, ca.publicKey) ? y.renk.yesil('İMZA GEÇERLİ') : y.renk.kirmizi('GEÇERSİZ'));
const sahte = belge.replace('yemekhane', 'yemekhane-giris');
y.satir('Değiştirilmiş belge', dogrula(sahte, ca.publicKey) ? y.renk.yesil('İMZA GEÇERLİ') : y.renk.kirmizi('İMZA GEÇERSİZ'));
const baskasi = crypto.generateKeyPairSync('ed25519');
y.satir('Başka birinin açık anahtarı', dogrula(belge, baskasi.publicKey) ? y.renk.yesil('İMZA GEÇERLİ') : y.renk.kirmizi('İMZA GEÇERSİZ'));
y.gozlem('Sertifika tam olarak budur: bir CA\'nın "bu açık anahtar bu alan adına aittir" cümlesine attığı imza.');

// 3) RSA ile şifreleme: posta kutusu benzetmesi
y.adim('RSA-OAEP: açık anahtarla kilitle, yalnız özel anahtarla aç (posta kutusu)');
let t0 = process.hrtime.bigint();
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
const rsaSure = Number(process.hrtime.bigint() - t0) / 1e6;
const kilitli = crypto.publicEncrypt({ key: rsa.publicKey, oaepHash: 'sha256' }, Buffer.from('Gizli not: kapı şifresi 4242'));
y.satir('Şifreli (384 bayt)', y.hexParca(kilitli.toString('hex')));
y.satir('Özel anahtarla açılan', crypto.privateDecrypt({ key: rsa.privateKey, oaepHash: 'sha256' }, kilitli).toString());

// 4) Anahtar boyu ve hız karşılaştırması
y.adim('Aynı güvenlik (yaklaşık 128 bit) için anahtar boyları ve üretim süreleri');
t0 = process.hrtime.bigint();
crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const ecSure = Number(process.hrtime.bigint() - t0) / 1e6;
y.satir('RSA 3072 bit', `${rsaSure.toFixed(1)} ms`);
y.satir('ECC P-256 (256 bit)', `${ecSure.toFixed(1)} ms`);
y.gozlem('ECC aynı güvenliği çok daha kısa anahtarla ve çok daha hızlı verir; modern TLS\'te varsayılandır. Asimetrik işlemler yine de yavaştır, bu yüzden TLS\'te yalnız el sıkışmada kullanılır.');

y.sorular([
  'Ortak sırrı iki taraf da biliyor ama ağdan hiç geçmedi. Bu nasıl mümkün? (Boya karıştırma benzetmesi)',
  'İmzayı doğrulamak için neden özel anahtara gerek yok?',
  'Sunucunun özel anahtarı yarın çalınsa, bugün kaydedilen trafik çözülebilir mi? (İleri gizlilik, slayt 14)',
]);

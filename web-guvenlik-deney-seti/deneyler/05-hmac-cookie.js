// DENEY 5 · HMAC ile imzalı cookie ve JWT: "imza bütünlük sağlar, gizlilik sağlamaz"
// Çalıştırma:  npm run d5
// İlgili slaytlar: 10, 20, 23

const crypto = require('crypto');
const y = require('../ortak/yazdir');

y.baslik(5, 'HMAC: imzalı cookie ve JWT');

const SIR = 'sunucudaki-gizli-anahtar-.env-dosyasinda-durur';

// express-session'ın cookie imzalama yöntemi (cookie-signature paketi) ile aynı mantık
const hmac = (deger, sir) => crypto.createHmac('sha256', sir).update(deger).digest('base64').replace(/=+$/, '');
const imzala = (deger, sir) => `${deger}.${hmac(deger, sir)}`;
function imzaCoz(imzali, sir) {
  const deger = imzali.slice(0, imzali.lastIndexOf('.'));
  const beklenen = Buffer.from(imzala(deger, sir));
  const gelen = Buffer.from(imzali);
  return beklenen.length === gelen.length && crypto.timingSafeEqual(beklenen, gelen) ? deger : false;
}

// 1) express-session cookie'si
y.adim('express-session cookie\'si nasıl oluşur?  sid = "s:" + ID + "." + HMAC(ID, secret)');
const sessionId = crypto.randomBytes(24).toString('base64url');
const cookie = 's:' + imzala(sessionId, SIR);
y.satir('Session ID (rastgele)', sessionId);
y.satir('Cookie değeri', cookie);
y.satir('Tarayıcıda görünen', encodeURIComponent(cookie).slice(0, 70) + '…');
try {
  const kutuphane = require('cookie-signature'); // express-session'ın kullandığı gerçek paket
  const ayni = kutuphane.sign(sessionId, SIR) === imzala(sessionId, SIR);
  y.satir('express-session ile aynı mı?', ayni ? y.renk.yesil('evet, birebir aynı') : y.renk.kirmizi('hayır'));
} catch {
  y.satir('express-session ile aynı mı?', y.renk.soluk('(önce npm install yapın)'));
}
y.gozlem('Demo uygulamasında DevTools → Cookies içinde gördüğünüz "s%3A…" değeri tam olarak bu biçimdedir.');

// 2) Kullanıcı cookie'yi değiştirirse
y.adim('Kullanıcı cookie\'deki ID\'yi değiştirmeye çalışırsa');
const oynanmis = imzala(sessionId, SIR).replace(/^./, (c) => (c === 'A' ? 'B' : 'A'));
y.satir('Orijinal cookie', imzaCoz(imzala(sessionId, SIR), SIR) ? y.renk.yesil('kabul') : y.renk.kirmizi('RED'));
y.satir('İlk harfi değiştirilmiş', imzaCoz(oynanmis, SIR) ? y.renk.yesil('kabul') : y.renk.kirmizi('RED – imza tutmuyor'));
y.satir('Yanlış secret ile', imzaCoz(imzala(sessionId, 'tahmin'), SIR) ? y.renk.yesil('kabul') : y.renk.kirmizi('RED'));
y.gozlem('Secret\'ı bilmeyen kişi geçerli imza üretemez. Bu yüzden secret koda gömülmez, .env\'de durur.');

// 3) Kötü fikir: rolü cookie'ye yazmak
y.adim('Kötü fikir: rol bilgisini İMZASIZ cookie\'ye yazmak');
y.satir('Sunucunun verdiği', 'kullanici=ogrenci01; rol=ogrenci');
y.satir('Kullanıcının DevTools ile yaptığı', y.renk.kirmizi('kullanici=ogrenci01; rol=admin'));
y.basarisiz('İmza yoksa sunucu bunu fark edemez. Altın kural: güvenilir durum sunucuda (session) tutulur.');

// 4) JWT HS256
y.adim('JWT (HS256): içi imzalı ama ŞİFRESİZ');
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const basl = { alg: 'HS256', typ: 'JWT' };
const govde = { sub: 'ogrenci01', rol: 'ogrenci', exp: Math.floor(Date.now() / 1000) + 1800 };
const jwtImzala = (h, g) => `${b64u(h)}.${b64u(g)}.${crypto.createHmac('sha256', SIR).update(`${b64u(h)}.${b64u(g)}`).digest('base64url')}`;
function jwtDogrula(token) {
  const [h, g, imza] = token.split('.');
  const baslik = JSON.parse(Buffer.from(h, 'base64url'));
  if (baslik.alg !== 'HS256') return `RED – beklenmeyen algoritma: ${baslik.alg}`; // algoritmayı sabitle!
  const beklenen = crypto.createHmac('sha256', SIR).update(`${h}.${g}`).digest('base64url');
  return beklenen === imza ? 'KABUL' : 'RED – imza tutmuyor';
}
const token = jwtImzala(basl, govde);
y.satir('Token', token.slice(0, 70) + '…');
const [, govdeB64] = token.split('.');
y.satir('Gövdeyi Base64 ile çöz', Buffer.from(govdeB64, 'base64url').toString());
y.gozlem('Secret olmadan da gövde okunabildi! JWT\'ye parola, TC kimlik no gibi gizli veri koymayın (jwt.io herkesin elinde).');

const sahteGovde = { ...govde, rol: 'admin' };
const [h0, , i0] = token.split('.');
const sahte = `${h0}.${b64u(sahteGovde)}.${i0}`;
const none = `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u(sahteGovde)}.`;
y.satir('Orijinal token', jwtDogrula(token));
y.satir('rol=admin yapılmış token', jwtDogrula(sahte));
y.satir('alg:none saldırısı', jwtDogrula(none));
y.gozlem('Doğrulayıcı algoritmayı sabitlemezse "alg: none" ile imzasız token kabul edilebilir. Bu, gerçek kütüphanelerde görülmüş klasik bir açıktır.');

y.sorular([
  'İmzalı bir cookie\'nin içeriğini kullanıcı okuyabilir mi? Değiştirebilir mi?',
  'HMAC ile dijital imzanın farkı nedir? JWT HS256 ile RS256\'yı bu açıdan karşılaştırın.',
  'Sunucu session\'ında "oturumu iptal etmek" kolaydır. JWT\'de neden zordur?',
]);

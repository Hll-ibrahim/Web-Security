// Web Teknolojileri – Web Güvenliği deney seti · DENEY 8: Yemekhane uygulaması
// Kullanım:  npm run guvensiz   |   npm run guvenli   |   npm run guvenli-https
//            (ya da: node uygulama/app.js guvensiz  |  node uygulama/app.js guvenli --https)
// HTTPS modu için önce Deney 7'yi çalıştırın (npm run d7 -- --test): sertifikalar/ klasörü oluşur.
//
// YALNIZCA DERS İÇİNDİR. Güvensiz mod bilerek açık bırakılmıştır; internete açmayın.

const fs = require('fs');
const path = require('path');
const https = require('https');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');

const MOD = (process.argv[2] || process.env.MOD || 'guvensiz').toLowerCase();
const GUVENLI = MOD === 'guvenli';
const SERT = path.join(__dirname, '..', 'sertifikalar');
const HTTPS_ISTENDI = process.argv.includes('--https') || process.env.HTTPS === '1';
const HTTPS_ACIK = HTTPS_ISTENDI && fs.existsSync(path.join(SERT, 'fullchain.crt')) && fs.existsSync(path.join(SERT, 'sunucu.key'));
if (HTTPS_ISTENDI && !HTTPS_ACIK) {
  console.log('HTTPS istendi ama sertifika yok. Önce:  npm run d7 -- --test   (HTTP ile devam ediliyor)\n');
}
const PORT = Number(process.env.PORT) || (HTTPS_ACIK ? 3443 : 3000);

// ---------------------------------------------------------------------------
// 1) Parola saklama: scrypt + kullanıcıya özel tuz (Node'un yerleşik crypto modülü)
// ---------------------------------------------------------------------------
function parolaHashle(parola) {
  const tuz = crypto.randomBytes(16);
  const ozet = crypto.scryptSync(parola, tuz, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${tuz.toString('hex')}$${ozet.toString('hex')}`;
}
function parolaDogrula(parola, kayit) {
  const [, tuzHex, ozetHex] = kayit.split('$');
  const beklenen = Buffer.from(ozetHex, 'hex');
  const hesaplanan = crypto.scryptSync(parola, Buffer.from(tuzHex, 'hex'), 64, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(beklenen, hesaplanan); // zamanlama saldırısına karşı sabit süreli karşılaştırma
}

const kullanicilar = {
  ogrenci01: { parola: parolaHashle('Konya42!'), bakiye: 500 },
  ogrenci02: { parola: parolaHashle('Selcuklu7?'), bakiye: 500 },
  saldirgan: { parola: parolaHashle('kotu123'), bakiye: 0 },
};
const defter = []; // ziyaretçi defteri mesajları

console.log('Veritabanında saklanan parola kaydı örneği (ogrenci01):');
console.log('  ' + kullanicilar.ogrenci01.parola.slice(0, 80) + '…\n');

// ---------------------------------------------------------------------------
// 2) Session ve cookie ayarları – iki mod arasındaki asıl fark burada
// ---------------------------------------------------------------------------
const app = express();
app.use(express.urlencoded({ extended: false }));

app.use(session({
  name: GUVENLI && HTTPS_ACIK ? '__Host-sid' : 'sid',
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: !GUVENLI,            // güvensiz: giriş yapmayana da ID ver (sabitleme demosu için)
  cookie: GUVENLI
    ? { httpOnly: true, sameSite: 'lax', secure: 'auto', maxAge: 30 * 60 * 1000, path: '/' }
    : { httpOnly: false, path: '/' },     // güvensiz: JavaScript cookie'yi okuyabilir
}));

if (GUVENLI) {
  app.use((req, res, next) => {
    // CSP (Content Security Policy): satır içi script ve dış kaynaklı görsel yasak
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; img-src 'self'; style-src 'self' 'unsafe-inline'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    if (HTTPS_ACIK) res.setHeader('Strict-Transport-Security', 'max-age=300'); // demo için kısa HSTS
    next();
  });
}

// ---------------------------------------------------------------------------
// Yardımcılar
// ---------------------------------------------------------------------------
const kacis = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cikti = (s) => (GUVENLI ? kacis(s) : s); // güvensiz mod: kullanıcı girdisini OLDUĞU GİBİ basar (XSS)

function csrfToken(req) {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString('hex');
  return req.session.csrf;
}
function csrfAlani(req) {
  return GUVENLI ? `<input type="hidden" name="_csrf" value="${csrfToken(req)}">` : '';
}
function csrfKontrol(req, res, next) {
  if (!GUVENLI) return next();
  const gelen = Buffer.from(String(req.body._csrf || ''));
  const beklenen = Buffer.from(String(req.session.csrf || ''));
  if (gelen.length === 0 || gelen.length !== beklenen.length || !crypto.timingSafeEqual(gelen, beklenen)) {
    console.log(`[CSRF ENGELLENDİ] ${req.method} ${req.path} – token yok/yanlış`);
    return res.status(403).send(sayfa('403', '<p class="hata">CSRF token geçersiz. İstek reddedildi.</p><a href="/">Geri</a>'));
  }
  next();
}
function girisGerekli(req, res, next) {
  if (!req.session.kullanici) return res.redirect('/login');
  next();
}

function sayfa(baslik, govde) {
  const renk = GUVENLI ? '#0B7A6C' : '#B4531A';
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>${baslik} · Yemekhane</title>
<style>
body{font-family:system-ui,Arial,sans-serif;max-width:760px;margin:32px auto;padding:0 16px;color:#13233A;background:#F5F4EF}
.mod{display:inline-block;padding:6px 12px;border-radius:8px;color:#fff;background:${renk};font-weight:600}
.kutu{background:#fff;border:1px solid #DEDAD0;border-radius:12px;padding:16px 20px;margin:16px 0}
input,textarea,button{font:inherit;padding:6px 10px;margin:4px 0}
code{background:#E9E6DD;padding:2px 6px;border-radius:4px}
.hata{color:#B4531A;font-weight:600}.mesaj{border-bottom:1px solid #eee;padding:8px 0}
</style></head><body>
<p class="mod">MOD: ${GUVENLI ? 'GÜVENLİ' : 'GÜVENSİZ'}</p>
<h1>${baslik}</h1>${govde}</body></html>`;
}

// ---------------------------------------------------------------------------
// Rotalar
// ---------------------------------------------------------------------------
app.get('/login', (req, res) => {
  res.send(sayfa('Giriş', `
<div class="kutu"><form method="POST" action="/login">${csrfAlani(req)}
<p>Kullanıcı: <input name="kullanici" value="ogrenci01"></p>
<p>Parola: <input name="parola" type="password" value="Konya42!"></p>
<button>Giriş yap</button></form></div>
<p>Şu anki oturum ID’si (ilk 8 karakter): <code>${req.sessionID ? req.sessionID.slice(0, 8) : '-'}</code></p>`));
});

app.post('/login', csrfKontrol, (req, res, next) => {
  const { kullanici, parola } = req.body;
  const k = kullanicilar[kullanici];
  if (!k || !parolaDogrula(parola || '', k.parola)) {
    return res.status(401).send(sayfa('Giriş', '<p class="hata">Kullanıcı adı veya parola hatalı.</p><a href="/login">Tekrar dene</a>'));
  }
  const oncekiId = req.sessionID.slice(0, 8);
  const tamamla = () => {
    req.session.kullanici = kullanici;
    console.log(`[GİRİŞ] ${kullanici} | önceki ID ${oncekiId} → yeni ID ${req.sessionID.slice(0, 8)}`);
    res.redirect('/');
  };
  if (GUVENLI) {
    // Oturum sabitlemeye (session fixation) karşı: girişte yeni ID
    req.session.regenerate((err) => (err ? next(err) : tamamla()));
  } else {
    tamamla(); // güvensiz: giriş öncesi ID aynen kullanılmaya devam eder
  }
});

app.post('/logout', csrfKontrol, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie(GUVENLI && HTTPS_ACIK ? '__Host-sid' : 'sid', { path: '/' });
    res.redirect('/login');
  });
});

app.get('/', girisGerekli, (req, res) => {
  const k = req.session.kullanici;
  const mesajlar = defter.map((m) => `<div class="mesaj"><b>${kacis(m.yazar)}:</b> ${cikti(m.metin)}</div>`).join('') || '<p>Henüz mesaj yok.</p>';
  res.send(sayfa('Yemekhane hesabım', `
<div class="kutu"><p>Hoş geldin <b>${kacis(k)}</b>. Yemek kartı bakiyen: <b>${kullanicilar[k].bakiye} TL</b></p>
<p>Oturum ID’si (ilk 8 karakter): <code>${req.sessionID.slice(0, 8)}</code></p>
<form method="POST" action="/logout">${csrfAlani(req)}<button>Çıkış</button></form></div>

<div class="kutu"><h3>Bakiye aktar</h3>
<form method="POST" action="/aktar">${csrfAlani(req)}
Alıcı: <input name="alici" value="ogrenci02"> Miktar: <input name="miktar" value="10" size="5">
<button>Aktar</button></form></div>

<div class="kutu"><h3>Ziyaretçi defteri</h3>
<form method="POST" action="/defter">${csrfAlani(req)}
<textarea name="metin" rows="2" cols="60" placeholder="Yemekler bugün nasıldı?"></textarea><br><button>Gönder</button></form>
${mesajlar}</div>`));
});

function aktar(req, res) {
  const kimden = req.session.kullanici;
  const alici = String(req.body.alici || req.query.alici || '');
  const miktar = parseInt(req.body.miktar || req.query.miktar, 10);
  if (!kullanicilar[alici] || !(miktar > 0) || kullanicilar[kimden].bakiye < miktar) {
    return res.status(400).send(sayfa('Aktarım', '<p class="hata">Geçersiz aktarım.</p><a href="/">Geri</a>'));
  }
  kullanicilar[kimden].bakiye -= miktar;
  kullanicilar[alici].bakiye += miktar;
  console.log(`[AKTARIM] ${kimden} → ${alici}: ${miktar} TL (${req.method}, Origin: ${req.get('origin') || '-'})`);
  res.redirect('/');
}

app.post('/aktar', girisGerekli, csrfKontrol, aktar);

// Güvensiz mod: durum değiştiren GET – SameSite=Lax bile bunu korumaz
app.get('/aktar', girisGerekli, (req, res) => {
  if (GUVENLI) return res.status(405).send(sayfa('405', '<p class="hata">Durum değiştiren işlem GET ile yapılamaz.</p>'));
  aktar(req, res);
});

app.post('/defter', girisGerekli, csrfKontrol, (req, res) => {
  defter.push({ yazar: req.session.kullanici, metin: String(req.body.metin || '').slice(0, 2000) });
  res.redirect('/');
});

// ---------------------------------------------------------------------------
const sunucu = HTTPS_ACIK
  ? https.createServer({ cert: fs.readFileSync(path.join(SERT, 'fullchain.crt')), key: fs.readFileSync(path.join(SERT, 'sunucu.key')) }, app)
  : require('http').createServer(app);

sunucu.listen(PORT, () => {
  console.log(`Mod: ${GUVENLI ? 'GÜVENLİ' : 'GÜVENSİZ'}  →  ${HTTPS_ACIK ? 'https' : 'http'}://localhost:${PORT}/login`);
  console.log('Kullanıcılar: ogrenci01 / Konya42!   ogrenci02 / Selcuklu7?');
});

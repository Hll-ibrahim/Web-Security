// DENEY 7 · Kendi güven zincirimizi kuralım: kök CA → ara CA → yaprak (localhost) ve yerel HTTPS sunucusu
// Çalıştırma:  npm run d7            (testlerden sonra sunucu açık kalır, Ctrl+C ile kapatın)
//              npm run d7 -- --test  (yalnız testler, sunucu kapanır)
// Üretilen dosyalar "sertifikalar/" klasörüne yazılır. Uygulama (npm run guvenli-https) da bunları kullanır.
// İlgili slaytlar: 15, 16, 17, 19

const fs = require('fs');
const path = require('path');
const tls = require('tls');
const https = require('https');
const crypto = require('crypto');
const y = require('../ortak/yazdir');

const KLASOR = path.join(__dirname, '..', 'sertifikalar');
const SADECE_TEST = process.argv.includes('--test');
const dosya = (ad) => path.join(KLASOR, ad);

async function sertifikalariUret() {
  let selfsigned;
  try { selfsigned = require('selfsigned'); } catch {
    y.basarisiz('"selfsigned" paketi bulunamadı. Önce  npm install  çalıştırın.');
    process.exit(1);
  }
  const simdi = new Date();
  const sonra = (gun) => new Date(simdi.getTime() + gun * 86400000);
  const ortak = { keyType: 'ec', curve: 'P-256', algorithm: 'sha256', notBeforeDate: simdi };

  const kok = await selfsigned.generate(
    [{ name: 'commonName', value: 'Web Teknolojileri Ders Kök CA' }, { name: 'organizationName', value: 'KTUN Ders Laboratuvarı' }],
    { ...ortak, notAfterDate: sonra(3650), extensions: [
      { name: 'basicConstraints', cA: true, critical: true },
      { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    ] });
  const ara = await selfsigned.generate(
    [{ name: 'commonName', value: 'Web Teknolojileri Ders Ara CA' }, { name: 'organizationName', value: 'KTUN Ders Laboratuvarı' }],
    { ...ortak, notAfterDate: sonra(1825), ca: { key: kok.private, cert: kok.cert }, extensions: [
      { name: 'basicConstraints', cA: true, pathLenConstraint: 0, critical: true },
      { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    ] });
  const yaprak = await selfsigned.generate(
    [{ name: 'commonName', value: 'localhost' }],
    { ...ortak, notAfterDate: sonra(90), ca: { key: ara.private, cert: ara.cert }, extensions: [
      { name: 'basicConstraints', cA: false, critical: true },
      { name: 'keyUsage', digitalSignature: true, critical: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectAltName', altNames: [{ type: 2, value: 'localhost' }, { type: 7, ip: '127.0.0.1' }] },
    ] });

  fs.mkdirSync(KLASOR, { recursive: true });
  fs.writeFileSync(dosya('kok-ca.crt'), kok.cert.trim() + '\n');
  fs.writeFileSync(dosya('ara-ca.crt'), ara.cert.trim() + '\n');
  fs.writeFileSync(dosya('sunucu.crt'), yaprak.cert.trim() + '\n');
  fs.writeFileSync(dosya('sunucu.key'), yaprak.private);
  const pem = (x) => x.trim() + '\n';
  fs.writeFileSync(dosya('fullchain.crt'), pem(yaprak.cert) + pem(ara.cert)); // sunucunun gönderdiği zincir: yaprak + ara
  // Kök ve ara CA'nın özel anahtarları bilerek kaydedilmiyor: gerçek hayatta kök anahtar çevrimdışı saklanır.
}

function sertifikaGoster(etiket, pem) {
  const x = new crypto.X509Certificate(pem);
  console.log('\n  ' + y.renk.kalin(etiket));
  y.satir('  Konu (Subject)', x.subject.replace(/\n/g, ', '));
  y.satir('  Veren (Issuer)', x.issuer.replace(/\n/g, ', '));
  y.satir('  Geçerlilik', `${new Date(x.validFrom).toLocaleDateString('tr-TR')} → ${new Date(x.validTo).toLocaleDateString('tr-TR')}`);
  y.satir('  CA mı?', x.ca ? 'evet (başka sertifika imzalayabilir)' : 'hayır (yaprak)');
  if (x.subjectAltName) y.satir('  SAN', x.subjectAltName);
  y.satir('  Parmak izi (SHA-256)', y.hexParca(x.fingerprint256.replace(/:/g, ''), 40));
  return x;
}

function istemciTesti(port, ca, servername) {
  return new Promise((coz) => {
    const s = tls.connect({ host: '127.0.0.1', port, servername, ...(ca ? { ca } : {}) }, () => {
      coz({ ok: true, protokol: s.getProtocol(), sifre: s.getCipher().standardName || s.getCipher().name });
      s.end();
    });
    s.on('error', (e) => coz({ ok: false, hata: e.code || e.message, mesaj: e.message }));
  });
}

(async () => {
  y.baslik(7, 'Güven zinciri ve yerel HTTPS');

  y.adim('Kök CA → Ara CA → localhost sertifikası üretiliyor');
  await sertifikalariUret();
  y.basarili(`Dosyalar yazıldı: ${path.relative(process.cwd(), KLASOR) || KLASOR}/ (kok-ca.crt, ara-ca.crt, sunucu.crt, sunucu.key, fullchain.crt)`);

  y.adim('Üç sertifikanın içine bakalım (openssl x509 -text komutunun karşılığı)');
  const xKok = sertifikaGoster('[KÖK]', fs.readFileSync(dosya('kok-ca.crt')));
  const xAra = sertifikaGoster('[ARA]', fs.readFileSync(dosya('ara-ca.crt')));
  const xYap = sertifikaGoster('[YAPRAK]', fs.readFileSync(dosya('sunucu.crt')));
  y.gozlem('Yaprağın "Veren"i ara CA, aranın "Veren"i kök CA. Kökün "Veren"i kendisi: kendinden imzalı.');
  y.gozlem('Sertifika dosyalarında özel anahtar YOK. Özel anahtar sunucu.key dosyasında, sunucuda kalır.');

  y.adim('İmzaları elle doğrulayalım: her sertifika bir üstündekinin açık anahtarıyla doğrulanır');
  y.satir('Yaprak, ara tarafından mı imzalı?', xYap.verify(xAra.publicKey) ? y.renk.yesil('evet') : y.renk.kirmizi('hayır'));
  y.satir('Ara, kök tarafından mı imzalı?', xAra.verify(xKok.publicKey) ? y.renk.yesil('evet') : y.renk.kirmizi('hayır'));
  y.satir('Kök kendini mi imzalamış?', xKok.verify(xKok.publicKey) ? y.renk.yesil('evet') : y.renk.kirmizi('hayır'));
  y.satir('Yaprak doğrudan kökle doğrulanır mı?', xYap.verify(xKok.publicKey) ? 'evet' : y.renk.sari('hayır – zincirde ara gerekli'));

  // İki HTTPS sunucusu: biri tam zinciri, diğeri yalnız yaprağı gönderiyor (sık yapılan hata)
  const anahtar = fs.readFileSync(dosya('sunucu.key'));
  const sayfa = (req, res) => {
    res.setHeader('Strict-Transport-Security', 'max-age=300'); // demo için 5 dakikalık HSTS
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    const c = req.socket.getCipher();
    res.end(`<!doctype html><meta charset="utf-8"><body style="font-family:system-ui;max-width:640px;margin:40px auto">
<h1>🔒 TLS ile bağlandınız</h1><p>Protokol: <b>${req.socket.getProtocol()}</b><br>Şifre takımı: <b>${c.standardName || c.name}</b></p>
<p>Sunucu bu sayfada <code>Strict-Transport-Security: max-age=300</code> başlığını gönderdi. Adres çubuğundaki uyarı simgesine tıklayıp sertifikayı inceleyin.</p></body>`);
  };
  const tamZincir = https.createServer({ key: anahtar, cert: fs.readFileSync(dosya('fullchain.crt')) }, sayfa).listen(3443);
  const yalnizYaprak = https.createServer({ key: anahtar, cert: fs.readFileSync(dosya('sunucu.crt')) }, sayfa).listen(3444);
  await new Promise((r) => setTimeout(r, 300));

  y.adim('Dört istemci testi (tarayıcının yaptığı kontrollerin aynısı)');
  const kokPem = fs.readFileSync(dosya('kok-ca.crt'));
  const testler = [
    ['1) Kök CA\'yı TANIMAYAN istemci', 3443, null, 'localhost', 'Tarayıcının "Bağlantınız gizli değil" uyarısı bunun karşılığıdır.'],
    ['2) Kök CA\'ya GÜVENEN istemci', 3443, kokPem, 'localhost', 'Zincir güvenilen bir köke ulaştı: kilit simgesi.'],
    ['3) Doğru kök, YANLIŞ alan adı', 3443, kokPem, 'yemekhane.example.com', 'Sertifika geçerli ama bu alan adına ait değil (SAN listesinde yok).'],
    ['4) Sunucu ara sertifikayı GÖNDERMİYOR', 3444, kokPem, 'localhost', 'Slayt 16\'daki sık hata: yalnız yaprak gönderilirse zincir kurulamaz.'],
  ];
  for (const [ad, port, ca, sn, aciklama] of testler) {
    const s = await istemciTesti(port, ca, sn);
    console.log('\n  ' + y.renk.kalin(ad));
    s.ok ? y.basarili(`Bağlandı: ${s.protokol}, ${s.sifre}`) : y.basarisiz(`Reddedildi: ${s.hata}`);
    y.gozlem(aciklama);
  }

  yalnizYaprak.close();
  if (SADECE_TEST) {
    tamZincir.close();
    y.sorular([
      'Kendinden imzalı bir sertifika trafiği şifreler mi? O hâlde tarayıcı neden uyarı veriyor?',
      'Sunucu neden kök sertifikayı göndermez?',
      'Let\'s Encrypt sertifikası almak için CA, alan adını kontrol ettiğinizi nasıl anlar? (ACME)',
    ]);
    return;
  }
  console.log('\n' + y.renk.kalin(y.renk.yesil('HTTPS sunucusu açık:  https://localhost:3443')));
  console.log('  • Tarayıcıda açın: "Bağlantınız gizli değil" uyarısını görün, Gelişmiş → sertifikayı inceleyin.');
  console.log('  • Uyarıyı geçerseniz sayfa TLS sürümünü ve şifre takımını gösterir. DevTools → Network → Headers\'ta HSTS başlığını bulun.');
  console.log('  • Kök CA\'yı bilgisayarınızın güven deposuna EKLEMEYİN; bu yalnızca ders içindir.');
  console.log('  • Kapatmak için Ctrl+C\n');
})();

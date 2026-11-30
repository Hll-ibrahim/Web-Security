// DENEY 6 · Gerçek bir sitenin TLS bağlantısını incele (openssl s_client'ın Node.js hâli)
// Çalıştırma:  npm run d6                   (varsayılan: www.ktun.edu.tr)
//              npm run d6 -- www.google.com
// İnternet bağlantısı gerekir. Windows'ta ek araç gerekmez.
// İlgili slaytlar: 12, 13, 14, 15, 16, 19

const tls = require('tls');
const http = require('http');
const https = require('https');
const y = require('../ortak/yazdir');

const HOST = process.argv[2] || 'www.ktun.edu.tr';
const PORT = Number(process.argv[3] || 443);

y.baslik(6, `TLS bağlantısını incele: ${HOST}`);

function baglan(secenek) {
  return new Promise((coz, reddet) => {
    // rejectUnauthorized:false → sertifika hatalı olsa da bağlantıyı inceleyebilelim; sonucu 'authorized' ile raporluyoruz
    const soket = tls.connect({ host: HOST, port: PORT, servername: HOST, timeout: 8000, rejectUnauthorized: false, ...secenek }, () => coz(soket));
    soket.on('error', reddet);
    soket.on('timeout', () => { soket.destroy(); reddet(new Error('zaman aşımı (8 sn)')); });
  });
}

const gun = (tarih) => Math.round((new Date(tarih) - Date.now()) / 86400000);
const cn = (ad) => (ad && (ad.CN || ad.O)) || '?';

(async () => {
  // 1) El sıkışma
  y.adim('TLS el sıkışması: hangi sürüm, hangi şifre takımı, hangi anahtar anlaşması?');
  let soket;
  try {
    soket = await baglan({});
  } catch (e) {
    y.basarisiz(`Bağlanılamadı: ${e.code === 'ENOTFOUND' ? 'alan adı bulunamadı (internet yok ya da ad yanlış)' : e.message}`);
    console.log('  İnternet bağlantısını ya da alan adını kontrol edin. Örnek:  npm run d6 -- www.google.com\n');
    process.exit(1);
  }
  const sifre = soket.getCipher();
  const anahtar = soket.getEphemeralKeyInfo();
  y.satir('Protokol', soket.getProtocol() === 'TLSv1.3' ? y.renk.yesil('TLSv1.3 (önerilen)') : y.renk.sari(soket.getProtocol() + ' (kabul edilebilir)'));
  y.satir('Şifre takımı', sifre.standardName || sifre.name);
  if (anahtar && anahtar.type) {
    y.satir('Anahtar anlaşması', `${anahtar.type} ${anahtar.name || ''} (${anahtar.size} bit) → geçici, ileri gizlilik var`);
  } else {
    // OpenSSL 3.5+ ile gelen Node sürümleri varsayılan olarak kuantum sonrası hibrit grubu (X25519MLKEM768) önerir.
    // Node bu grubu raporlayamadığı için bilgi boş döner. Klasik grupla bir kez daha bağlanıp karşılaştırıyoruz.
    y.satir('Anahtar anlaşması', y.renk.sari('grup adı raporlanamadı (aşağıya bakın)'));
    try {
      const klasik = await baglan({ ecdhCurve: 'X25519:P-256' });
      const k = klasik.getEphemeralKeyInfo();
      klasik.end();
      y.satir('Yalnız klasik gruplarla', `${k.type || '?'} ${k.name || ''} (${k.size || '?'} bit)`);
      y.gozlem(`Node\'un OpenSSL ${process.versions.openssl} sürümü varsayılan olarak X25519MLKEM768 (X25519 + ML-KEM kuantum sonrası hibrit) önerir. Klasik gruplarla bağlantı sorunsuz kurulduğuna göre, varsayılan bağlantıda büyük olasılıkla hibrit grup seçildi (slayt 7).`);
    } catch (e) {
      y.satir('Yalnız klasik gruplarla', `bağlanılamadı: ${e.code || e.message}`);
    }
  }
  y.satir('Sertifika doğrulandı mı?', soket.authorized ? y.renk.yesil('evet, güvenilen bir köke ulaşıyor') : y.renk.kirmizi(`HAYIR: ${soket.authorizationError}`));
  if (!soket.authorized) y.gozlem('Tarayıcı bu durumda "Bağlantınız gizli değil" uyarısı verirdi. Bilgileri yine de inceleyebilmek için bağlantıyı sürdürüyoruz.');

  // 2) Sertifika zinciri
  y.adim('Sertifika zinciri: yapraktan köke');
  let sert = soket.getPeerCertificate(true);
  const gorulen = new Set();
  let seviye = 0;
  while (sert && sert.fingerprint256 && !gorulen.has(sert.fingerprint256)) {
    gorulen.add(sert.fingerprint256);
    const kok = sert.issuerCertificate && sert.issuerCertificate.fingerprint256 === sert.fingerprint256;
    const tur = seviye === 0 ? 'YAPRAK' : kok ? 'KÖK' : 'ARA';
    console.log('\n  ' + y.renk.kalin(`[${seviye}] ${tur}`));
    y.satir('  Konu (Subject)', cn(sert.subject));
    y.satir('  Veren (Issuer)', cn(sert.issuer));
    y.satir('  Geçerlilik', `${new Date(sert.valid_from).toLocaleDateString('tr-TR')} → ${new Date(sert.valid_to).toLocaleDateString('tr-TR')}  (${gun(sert.valid_to)} gün kaldı)`);
    if (seviye === 0) {
      y.satir('  SAN (alan adları)', (sert.subjectaltname || '-').replace(/DNS:/g, '').slice(0, 90));
      y.satir('  Açık anahtar', sert.asn1Curve ? `EC ${sert.asn1Curve}` : `RSA ${sert.bits} bit`);
      const omur = Math.round((new Date(sert.valid_to) - new Date(sert.valid_from)) / 86400000);
      y.satir('  Toplam ömür', `${omur} gün`);
    }
    if (kok) break;
    sert = sert.issuerCertificate;
    seviye++;
  }
  soket.end();
  y.gozlem('Tarayıcı zinciri yapraktan köke kadar imzaları kontrol eder. Kök sertifika işletim sisteminizin güven deposunda hazır gelir.');

  // 3) Eski protokol denemesi
  y.adim('Eski protokol (TLS 1.1) ile bağlanmayı dene');
  try {
    const eski = await baglan({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' });
    y.basarisiz(`Sunucu TLS 1.1'i KABUL ETTİ (${eski.getProtocol()}). Kapatılmalı!`);
    eski.end();
  } catch (e) {
    y.basarili(`Bağlantı kurulamadı: ${e.code || e.message}`);
    y.gozlem('TLS 1.0 ve 1.1, RFC 8996 ile 2021\'de resmen kaldırıldı. (Not: hata, istemci tarafındaki OpenSSL\'in de eski sürümü reddetmesinden kaynaklanıyor olabilir.)');
  }

  // 4) HTTP → HTTPS yönlendirmesi ve HSTS (yalnız standart 443 portunda anlamlı)
  if (PORT === 443) {
  y.adim('HTTP → HTTPS yönlendirmesi ve HSTS başlığı');
  await new Promise((bitti) => {
    http.get({ host: HOST, path: '/', timeout: 8000 }, (res) => {
      const konum = res.headers.location || '-';
      y.satir('http:// isteğinin cevabı', `${res.statusCode}  →  ${konum}`);
      (res.statusCode >= 300 && res.statusCode < 400 && konum.startsWith('https'))
        ? y.basarili('Düz HTTP isteği HTTPS\'e yönlendiriliyor.')
        : y.basarisiz('HTTP\'den HTTPS\'e yönlendirme görülmedi.');
      res.resume(); bitti();
    }).on('error', (e) => { y.satir('http:// isteği', `hata: ${e.message}`); bitti(); })
      .on('timeout', function () { this.destroy(); });
  });
  await new Promise((bitti) => {
    https.get({ host: HOST, path: '/', timeout: 8000 }, (res) => {
      const hsts = res.headers['strict-transport-security'];
      y.satir('Strict-Transport-Security', hsts ? y.renk.yesil(hsts) : y.renk.sari('yok'));
      if (!hsts) y.gozlem('HSTS yoksa ilk ziyaret SSL stripping saldırısına açıktır (slayt 19).');
      res.resume(); bitti();
    }).on('error', (e) => { y.satir('https:// isteği', `hata: ${e.message}`); bitti(); })
      .on('timeout', function () { this.destroy(); });
  });
  }

  y.sorular([
    'Şifre takımı adını parçalarına ayırın: hangi kısım veri şifrelemesi, hangi kısım hash?',
    'Sertifikanın toplam ömrü kaç gün? 15 Mart 2027\'den sonra en fazla kaç gün olabilecek?',
    'Aynı deneyi kendi sitenizle ya da www.google.com ile tekrarlayın. Ne farklı?',
  ]);
})();

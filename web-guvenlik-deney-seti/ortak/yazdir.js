// Deneylerde ortak kullanılan, renkli ve okunaklı terminal çıktısı yardımcıları.
// Ek paket gerektirmez. Renkleri kapatmak için: RENK=0

const RENKLI = process.env.RENK !== '0' && process.stdout.isTTY !== false;
const r = (kod) => (s) => (RENKLI ? `\x1b[${kod}m${s}\x1b[0m` : String(s));

const renk = {
  kalin: r('1'),
  soluk: r('2'),
  kirmizi: r('31'),
  yesil: r('32'),
  sari: r('33'),
  mavi: r('34'),
  mor: r('35'),
  camgobegi: r('36'),
};

function baslik(no, ad) {
  const cizgi = '═'.repeat(64);
  console.log('\n' + renk.camgobegi(cizgi));
  console.log(renk.kalin(renk.camgobegi(`  DENEY ${no} · ${ad}`)));
  console.log(renk.camgobegi(cizgi));
}

function adim(metin) {
  console.log('\n' + renk.kalin(renk.mavi('▶ ' + metin)));
}

function satir(etiket, deger) {
  console.log('  ' + renk.soluk(etiket.padEnd(32)) + ' ' + deger);
}

function gozlem(metin) {
  console.log('  ' + renk.sari('GÖZLEM: ') + metin);
}

function basarili(metin) {
  console.log('  ' + renk.yesil('✔ ' + metin));
}

function basarisiz(metin) {
  console.log('  ' + renk.kirmizi('✘ ' + metin));
}

function sorular(liste) {
  console.log('\n' + renk.kalin(renk.mor('? Tartışma soruları')));
  liste.forEach((s, i) => console.log('  ' + renk.mor(`${i + 1}.`) + ' ' + s));
  console.log('');
}

// Uzun onaltılık (hex) değerleri ekranda okunur parçalara böler
function hexParca(hex, uzunluk = 64) {
  return hex.length > uzunluk ? hex.slice(0, uzunluk) + renk.soluk('…') : hex;
}

module.exports = { renk, baslik, adim, satir, gozlem, basarili, basarisiz, sorular, hexParca };

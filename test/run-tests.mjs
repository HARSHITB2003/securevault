// Run with: node test/run-tests.mjs   (from the project root, Node 20+)
// Verifies the crypto and origin-binding logic outside the browser.



globalThis.btoa = s => Buffer.from(s,'binary').toString('base64');
globalThis.atob = s => Buffer.from(s,'base64').toString('binary');

const m = await import('../crypto.js');

// 1. Round-trip encryption
const salt = m.randomBytes(16);
const key = await m.deriveKey('correct horse battery staple', salt);
const cipher = await m.encryptJSON(key, { entries:[{origin:'https://github.com',username:'harshit'}] });
const back = await m.decryptJSON(key, cipher);
console.log('1. Encrypt/decrypt round-trip:', back.entries[0].origin === 'https://github.com' ? 'PASS' : 'FAIL');

// 2. Wrong password must fail
const wrongKey = await m.deriveKey('wrong password', salt);
let rejected = false;
try { await m.decryptJSON(wrongKey, cipher); } catch { rejected = true; }
console.log('2. Wrong master password rejected:', rejected ? 'PASS' : 'FAIL');

// 3. Tampered ciphertext must fail (GCM auth tag)
const tampered = { ...cipher, ct: cipher.ct.slice(0,-4) + 'AAAA' };
let tamperCaught = false;
try { await m.decryptJSON(key, tampered); } catch { tamperCaught = true; }
console.log('3. Tampered ciphertext detected:', tamperCaught ? 'PASS' : 'FAIL');

// 4. ORIGIN BINDING - the core contribution
console.log('\n4. Origin binding tests (stored: https://github.com)');
const cases = [
  ['https://github.com',                 true,  'legitimate site'],
  ['https://github.com.secure-login.co', false, 'suffix/lookalike domain'],
  ['http://github.com',                  false, 'protocol downgrade'],
  ['https://xn--gthub-tdd.com',          false, 'punycode homograph'],
  ['https://login.github.com',           false, 'subdomain'],
  ['https://github.com:8443',            false, 'port mismatch'],
  ['https://githubb.com',                false, 'typosquat'],
];
let allPass = true;
for (const [origin, expected, label] of cases) {
  const v = m.checkOrigin('https://github.com', origin);
  const ok = v.allowed === expected;
  if (!ok) allPass = false;
  console.log(`   ${ok?'PASS':'FAIL'}  ${v.allowed?'ALLOW ':'REFUSE'}  ${origin.padEnd(36)} (${label})`);
}
console.log('   All origin cases correct:', allPass ? 'PASS' : 'FAIL');

// 5. Generator
const pw = m.generatePassword(20);
console.log('\n5. Generated password:', pw, '| length', pw.length, pw.length===20?'PASS':'FAIL');
console.log('   Strength:', JSON.stringify(m.strengthOf(pw)));

// 6. Uniqueness
const set = new Set(); for (let i=0;i<500;i++) set.add(m.generatePassword(16));
console.log('6. 500 generated, unique:', set.size, set.size===500?'PASS':'FAIL');

// 7. SHA-1 known vector for HIBP
const h = await m.sha1Hex('password');
console.log('7. SHA-1("password"):', h, h==='5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8'?'PASS':'FAIL');

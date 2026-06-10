// Exponenciação modular rápida: (base ^ exp) mod m
// Usada na cifragem C = M^e mod n e na decifragem M = C^d mod n.
function powMod(base, exp, m) {
  base %= m;
  let result = 1n;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    exp >>= 1n;
    base = (base * base) % m;
  }
  return result;
}

// Máximo divisor comum (Euclides) — usado para checar se e é coprimo com φ(n).
function gcd(a, b) {
  while (b > 0n) [a, b] = [b, a % b];
  return a;
}

// Algoritmo de Euclides estendido: retorna [g, x, y] com a*x + b*y = g.
function egcd(a, b) {
  if (b === 0n) return [a, 1n, 0n];
  const [g, x, y] = egcd(b, a % b);
  return [g, y, x - (a / b) * y];
}

// Inverso modular: encontra d tal que (e * d) ≡ 1 (mod phi).
// É o passo "Calcular o expoente privado d" da seção 4.1.
function modInverse(e, phi) {
  const [g, x] = egcd(e, phi);
  if (g !== 1n) throw new Error('e não é coprimo com φ(n); não há inverso.');
  return ((x % phi) + phi) % phi;
}

// Teste de primalidade simples (suficiente para esta versão didática).
function isPrime(n) {
  if (n < 2n) return false;
  for (let i = 2n; i * i <= n; i++) if (n % i === 0n) return false;
  return true;
}

// ---------------------------------------------------------------------------
// 4.1 Geração das chaves
// ---------------------------------------------------------------------------
function gerarChaves(p, q, e) {
  p = BigInt(p);
  q = BigInt(q);
  e = BigInt(e);

  if (!isPrime(p) || !isPrime(q)) throw new Error('p e q devem ser primos.');
  if (p === q) throw new Error('p e q devem ser distintos.');

  const n = p * q;                       // n = p × q
  const phi = (p - 1n) * (q - 1n);       // φ(n) = (p-1)(q-1)

  if (gcd(e, phi) !== 1n) {
    throw new Error(`e=${e} não é coprimo com φ(n)=${phi}. Escolha outro e.`);
  }

  const d = modInverse(e, phi);          // d ≡ e⁻¹ (mod φ(n))

  return {
    publica:  { n, e },  // (n, e) — pode ser divulgada
    privada:  { n, d },  // (n, d) — mantida em segredo
    _info:    { p, q, phi }, // só para fins didáticos / depuração
  };
}

// ---------------------------------------------------------------------------
// 4.2 Cifragem e Decifragem
// ---------------------------------------------------------------------------

// C = M^e mod n  (cifra com a chave PÚBLICA)
function cifrar(M, chavePublica) {
  M = BigInt(M);
  if (M >= chavePublica.n) {
    throw new Error(`Mensagem ${M} >= n (${chavePublica.n}). Use n maior ou divida a mensagem.`);
  }
  return powMod(M, chavePublica.e, chavePublica.n);
}

// M = C^d mod n  (decifra com a chave PRIVADA)
function decifrar(C, chavePrivada) {
  C = BigInt(C);
  return powMod(C, chavePrivada.d, chavePrivada.n);
}

// ---------------------------------------------------------------------------
// Cifragem de TEXTO: cada caractere é cifrado pelo seu código (charCodeAt)
// ---------------------------------------------------------------------------
function cifrarTexto(texto, chavePublica) {
  return Array.from(texto).map((ch) =>
    cifrar(BigInt(ch.codePointAt(0)), chavePublica).toString()
  );
}

function decifrarTexto(blocos, chavePrivada) {
  return blocos
    .map((c) => String.fromCodePoint(Number(decifrar(BigInt(c), chavePrivada))))
    .join('');
}

module.exports = {
  gerarChaves, cifrar, decifrar,
  cifrarTexto, decifrarTexto,
  powMod, gcd, modInverse,
};

// ---------------------------------------------------------------------------
// DEMONSTRAÇÃO — roda só quando o arquivo é executado direto (node rsa.js)
// ---------------------------------------------------------------------------
if (require.main === module) {
  console.log('=== Exemplo didático da aula (p=11, q=17, e=7) ===\n');

  // Seção 5 do documento: p=11, q=17, e=7  →  n=187, φ=160, d=23
  const chaves = gerarChaves(11, 17, 7);
  console.log('p =', chaves._info.p.toString(), ' q =', chaves._info.q.toString());
  console.log('n =', chaves.publica.n.toString());
  console.log('φ(n) =', chaves._info.phi.toString());
  console.log('Chave pública (n, e) =', `(${chaves.publica.n}, ${chaves.publica.e})`);
  console.log('Chave privada (n, d) =', `(${chaves.privada.n}, ${chaves.privada.d})`);
  console.log('(o documento prevê d = 23)\n');

  // --- Cifragem / decifragem de um número ---
  const M = 65n; // precisa ser < n (187)
  const C = cifrar(M, chaves.publica);
  const D = decifrar(C, chaves.privada);
  console.log('--- Cifragem de um número ---');
  console.log(`Mensagem original M = ${M}`);
  console.log(`Cifrada     C = M^e mod n = ${C}`);
  console.log(`Decifrada   M = C^d mod n = ${D}`);
  console.log(`Recuperou corretamente? ${M === D ? 'SIM ✅' : 'NÃO ❌'}\n`);

  // --- Cifragem / decifragem de texto ---
  // n=187 só comporta códigos < 187, então usamos um texto ASCII simples.
  const texto = 'RSA';
  const cifrado = cifrarTexto(texto, chaves.publica);
  const decifrado = decifrarTexto(cifrado, chaves.privada);
  console.log('--- Cifragem de texto ---');
  console.log(`Texto original: "${texto}"`);
  console.log(`Cifrado (por caractere): [${cifrado.join(', ')}]`);
  console.log(`Decifrado: "${decifrado}"`);
  console.log(`Recuperou corretamente? ${texto === decifrado ? 'SIM ✅' : 'NÃO ❌'}`);
}

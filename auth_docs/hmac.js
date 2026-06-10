// HMAC = Hash-based Message Authentication Code.
// Combina uma CHAVE SECRETA com a MENSAGEM (o arquivo) para produzir um
// código de autenticação. Sem a chave certa, não há como gerar o mesmo código.
// Definição (RFC 2104):
//   HMAC(K, m) = H( (K' ⊕ opad) || H( (K' ⊕ ipad) || m ) )
// onde K' é a chave ajustada para o tamanho de bloco (64 bytes no SHA-256).

const { sha256Bytes, toHex } = require('./sha256-bytes');

const BLOCK_SIZE = 64; // tamanho de bloco do SHA-256, em bytes

function hmacSha256(keyBytes, msgBytes) {
  let key = Array.from(keyBytes);

  // 1. Se a chave for maior que o bloco, ela é primeiro "hasheada".
  if (key.length > BLOCK_SIZE) {
    key = Array.from(sha256Bytes(key));
  }
  // 2. Preenche a chave com zeros até o tamanho de bloco.
  while (key.length < BLOCK_SIZE) key.push(0x00);

  // 3. Cria os paddings interno (ipad) e externo (opad).
  const ipad = key.map((b) => b ^ 0x36);
  const opad = key.map((b) => b ^ 0x5c);

  // 4. inner = H(ipad || mensagem)
  const inner = sha256Bytes(ipad.concat(Array.from(msgBytes)));

  // 5. HMAC = H(opad || inner)
  return sha256Bytes(opad.concat(Array.from(inner)));
}

// Compara dois hashes byte a byte (em tempo constante, evita timing attack).
function equal(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

module.exports = { hmacSha256, equal, toHex };

// autenticar.js — Autenticação de documentos via HMAC-SHA256 (sem bibliotecas de cripto)
// Como funciona:
//   - "gerar" lê o arquivo (qualquer formato) e a chave secreta, e produz um
//     código HMAC-SHA256 em hexadecimal. Guarde esse código.
//   - "verificar" recalcula o código com o arquivo e a chave fornecidos e
//     compara com o código esperado. Se o arquivo foi alterado de qualquer
//     forma — 1 byte que seja — ou a chave estiver errada, o código muda e
//     o arquivo é declarado INVÁLIDO.

const fs = require('fs');
const { hmacSha256, equal, toHex } = require('./hmac');

// A única coisa que usa biblioteca aqui é a LEITURA do arquivo do disco
// (fs) — não há cripto pronta envolvida.
function lerArquivo(caminho) {
  try {
    return fs.readFileSync(caminho); // Buffer = array de bytes
  } catch (e) {
    console.error(`Erro: não consegui ler o arquivo "${caminho}".`);
    process.exit(1);
  }
}

const chaveParaBytes = (str) => Array.from(Buffer.from(str, 'utf8'));

const [, , comando, arquivo, chave, codigoEsperado] = process.argv;

if (comando === 'gerar' && arquivo && chave) {
  const dados = lerArquivo(arquivo);
  const codigo = toHex(hmacSha256(chaveParaBytes(chave), dados));
  console.log('\nCódigo de autenticação (HMAC-SHA256):');
  console.log(codigo);
  console.log('\nGuarde este código. Use-o no comando "verificar".\n');

} else if (comando === 'verificar' && arquivo && chave && codigoEsperado) {
  const dados = lerArquivo(arquivo);
  const codigoAtual = hmacSha256(chaveParaBytes(chave), dados);

  // converte o código esperado (hex) de volta para bytes
  const esperadoBytes = [];
  for (let i = 0; i < codigoEsperado.length; i += 2) {
    esperadoBytes.push(parseInt(codigoEsperado.substr(i, 2), 16));
  }

  const valido = equal(codigoAtual, Uint8Array.from(esperadoBytes));

  console.log('\nArquivo:   ' + arquivo);
  console.log('Calculado: ' + toHex(codigoAtual));
  console.log('Esperado:  ' + codigoEsperado);
  if (valido) {
    console.log('\nARQUIVO AUTÊNTICO — chave correta e conteúdo íntegro.\n');
    process.exit(0);
  } else {
    console.log('\nARQUIVO INVÁLIDO — o conteúdo foi alterado ou a chave está errada.\n');
    process.exit(1);
  }

} else {
  console.log(`
Autenticação de documentos (HMAC-SHA256)

Uso:
  Gerar código de um arquivo:
    node autenticar.js gerar <arquivo> <chave-secreta>

  Verificar autenticidade:
    node autenticar.js verificar <arquivo> <chave-secreta> <codigo-esperado>

Exemplo:
  node autenticar.js gerar contrato.pdf minhaChave123
  node autenticar.js verificar contrato.pdf minhaChave123 a1b2c3...
`);
  process.exit(1);
}

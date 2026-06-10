// Você digita as mensagens e alterna entre ser BOB e ser ALICE.
// Cada mensagem é cifrada com a chave PÚBLICA de quem vai RECEBER,
// e só é lida com a chave PRIVADA do destinatário.

const readline = require('readline');
const { gerarChaves, cifrarTexto, decifrarTexto } = require('./rsa');

// e = 65537 é o expoente público clássico do RSA real.
const E = 65537;

// Cada usuário tem seu próprio par de chaves (primos distintos).
const bob   = { nome: 'Bob',   ...gerarChaves(269, 271, E) };
const alice = { nome: 'Alice', ...gerarChaves(257, 263, E) };

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const pergunta = (texto) => new Promise((res) => rl.question(texto, res));

function linha() {
  console.log('─'.repeat(60));
}

async function main() {
  console.clear();
  linha();
  console.log('   CHAT RSA INTERATIVO — Criptografia Assimétrica');
  linha();
  console.log('Cada usuário tem um par de chaves. As públicas são abertas;');
  console.log('as privadas, secretas. Você vai alternar entre Bob e Alice.\n');
  console.log('Chaves públicas (divulgadas a todos):');
  console.log(`  Bob:   (n=${bob.publica.n}, e=${bob.publica.e})`);
  console.log(`  Alice: (n=${alice.publica.n}, e=${alice.publica.e})`);
  linha();
  console.log('Digite as mensagens. Escreva "sair" a qualquer momento para encerrar.\n');

  // Quem fala em cada turno, alternando.
  let remetente = bob;
  let destinatario = alice;

  while (true) {
    const texto = await pergunta(`\n[${remetente.nome} → ${destinatario.nome}] digite a mensagem: `);

    if (texto.trim().toLowerCase() === 'sair') {
      console.log('\nEncerrando o chat. Até logo!');
      break;
    }
    if (texto.trim() === '') {
      console.log('(mensagem vazia, tente de novo)');
      continue;
    }

    // 1. Remetente cifra com a chave PÚBLICA do destinatário.
    const cifrado = cifrarTexto(texto, destinatario.publica);

    console.log(`\n  🔒 ${remetente.nome} cifra com a chave pública de ${destinatario.nome}.`);
    console.log(`     O que trafega pela rede (ilegível para terceiros):`);
    console.log(`     [${cifrado.slice(0, 10).join(', ')}${cifrado.length > 10 ? ', ...' : ''}]`);

    // 2. Destinatário decifra com a SUA chave privada.
    const recuperado = decifrarTexto(cifrado, destinatario.privada);
    console.log(`\n  🔓 ${destinatario.nome} decifra com sua chave privada e lê:`);
    console.log(`     "${recuperado}"`);

    // 3. Troca os papéis: agora quem recebeu vai responder.
    [remetente, destinatario] = [destinatario, remetente];
  }

  rl.close();
}

main();

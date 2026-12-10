---
title: "Criptografia pós-quântica na prática"
subtitle: "Guia didático do mangaba-pqc: do conceito ao uso no mercado"
author: "Mangaba AI (Dheiver Santos)"
date: "Dezembro de 2026"
lang: pt-BR
---

# Antes de começar

Este livro explica, do zero, o que é criptografia pós-quântica e como o
**mangaba-pqc** a coloca em produção em bancos, hospitais, governo, IoT e nuvem.
Você não precisa saber matemática avançada. Precisa saber o que é uma senha, um
certificado HTTPS e um terminal.

O livro tem três partes:

1. **Fundamentos:** por que o computador quântico ameaça a criptografia atual e o que a substitui.
2. **O repositório por dentro:** cada peça do mangaba-pqc, o que faz e por que foi desenhada assim.
3. **Na prática:** comandos, cenários de mercado, testes e como vender e implantar.

Cada capítulo termina com um quadro **"Para fixar"**.

# Parte I: Fundamentos

## 1. O problema: "colher agora, decifrar depois"

Quase toda a internet se apoia em dois problemas matemáticos difíceis:

- **fatorar números grandes**, a base do RSA;
- **calcular logaritmos discretos em curvas elípticas**, a base do ECDH, do ECDSA e do Ed25519.

Um computador clássico levaria bilhões de anos para quebrá-los. Um computador
quântico grande, rodando o **algoritmo de Shor**, resolve os dois em tempo viável.
Esse computador ainda não existe. Por que se preocupar hoje?

Porque o adversário não precisa esperar. Ele **grava hoje** o tráfego cifrado de
um banco ou de um hospital e **decifra daqui a dez anos**. Isso se chama
*harvest now, decrypt later*. Para dados que precisam ficar secretos por muito
tempo (prontuário médico, segredo industrial, dados de governo), o risco já é atual.

Existe um segundo risco, o da **assinatura**. Quando o computador quântico
existir, alguém poderá falsificar assinaturas RSA e ECDSA. Documentos e
firmwares assinados hoje, com validade longa, perdem a garantia.

> **Prazo oficial.** O rascunho NIST IR 8547 prevê descontinuar RSA-2048 e P-256
> depois de **2030** e proibi-los depois de **2035**. A NSA (CNSA 2.0) pede
> migração ainda mais cedo em sistemas de segurança nacional.

**Para fixar:** o perigo não começa quando o computador quântico ficar pronto.
Ele começa no dia em que um dado sensível é gravado por alguém.

## 2. A solução: os novos padrões do NIST

Em agosto de 2024 o NIST publicou três padrões, depois de oito anos de concurso
público:

- **FIPS 203: ML-KEM** (antigo Kyber). Serve para **trocar chaves e cifrar**.
  Baseia-se em reticulados (*lattices*), problemas para os quais não se conhece
  atalho quântico.
- **FIPS 204: ML-DSA** (antigo Dilithium). Serve para **assinar**. Também usa reticulados.
- **FIPS 205: SLH-DSA** (antigo SPHINCS+). Serve para **assinar** e se baseia só
  em funções de hash. É mais lento e maior, mas tem a hipótese de segurança mais
  conservadora que existe.

Em 2025 o NIST escolheu o **HQC** como KEM reserva, de família matemática
diferente (códigos corretores de erro). O padrão **FN-DSA** (Falcon), de
assinaturas menores, está a caminho como FIPS 206.

Os números indicam o nível de segurança:

- **ML-KEM-768** ≈ AES-192 (nível 3);
- **ML-KEM-1024** ≈ AES-256 (nível 5);
- **ML-DSA-44, 65 e 87** correspondem aos níveis 2, 3 e 5.

**Para fixar:** ML-KEM cifra, ML-DSA assina e SLH-DSA assina com máxima
cautela. Os três são padrões oficiais, não experimentos.

## 3. Por que "híbrido"?

Os algoritmos pós-quânticos são novos. A matemática é sólida, mas as
implementações têm poucos anos de estrada. A solução adotada pela indústria
(Google, Cloudflare, Apple, Signal) é o modo **híbrido**: usar **o clássico e o
pós-quântico ao mesmo tempo** e combinar os dois.

A regra é simples:

- **na cifragem**, o atacante precisa quebrar **os dois** para ler o dado;
- **na assinatura**, as **duas** precisam ser válidas para o documento ser aceito.

Se amanhã descobrirem uma falha no ML-KEM, o X25519 ainda protege. Se o
computador quântico chegar, o ML-KEM protege.

Em 2026 a maior parte da web já faz isso no TLS, com o grupo **X25519MLKEM768**.
Nossa medição de 10/12/2026 mostra **35 de 44 sites** de bancos, governo, saúde,
telecom, varejo e nuvem já negociando chave híbrida. Mas **todos os 44** ainda
usam certificado RSA ou ECDSA. A troca de chaves migrou; a autenticação ainda não.

**Para fixar:** híbrido é cinto de segurança mais airbag. Um não dispensa o outro.

## 4. A metodologia: do artigo ao código

O mangaba-pqc segue o levantamento de **Chhetri et al. (arXiv:2510.10436)**, em
revisão na *ACM Computing Surveys*. Ele foi escolhido entre os artigos recentes
porque vai do algoritmo à implantação e traz recomendações práticas.

As recomendações do artigo viram código assim:

- **ML-KEM é o KEM padrão** → HPKE com híbridos ML-KEM-768/1024.
- **Migração híbrida** → X-Wing, MLKEM768-P256 e MLKEM1024-P384; assinaturas compostas com Ed25519.
- **ML-DSA para assinaturas gerais** → perfil `general` (Ed25519 + ML-DSA-65).
- **SLH-DSA para alta garantia** → perfil `high-assurance`.
- **Agilidade criptográfica** → todo dado cifrado carrega o número da suíte; uma política diz quais suítes valem.
- **Inventário antes de migrar** → `mpqc scan` gera o inventário (CBOM).

O processo de migração tem cinco passos:

**Descobrir → Priorizar → Migrar em híbrido → Verificar → Aposentar o legado**

**Para fixar:** não se migra o que não se conhece. O primeiro entregável a um
cliente é sempre o inventário.

# Parte II: O repositório por dentro

## 5. Visão geral

O mangaba-pqc é escrito em **Go** e vira **um único binário**, o `mpqc`, sem
dependências externas. O mesmo código funciona de três formas:

- **linha de comando (CLI)**, para operadores e pipelines de CI;
- **API REST**, para sistemas em Java, .NET, Node ou Python;
- **biblioteca Go**, para quem programa em Go.

Por que Go e não Python?

- **Biblioteca padrão:** a do Go já traz ML-KEM, ML-DSA, HPKE e TLS híbrido.
- **FIPS 140-3:** o Go tem um módulo criptográfico próprio, em processo de validação.
- **Desempenho:** usa todos os núcleos e sobe na hora.

O fluxo de uma requisição é este:

**Sistema do cliente → API (chave de acesso, limites, auditoria) → pacotes de
criptografia → cofre de chaves (senha ou HashiCorp Vault)**

Os pacotes ficam em `pkg/`:

- `suite`: catálogo de suítes, perfis e política;
- `envelope`: cifragem híbrida;
- `sign`: assinaturas compostas;
- `pqx509`: certificados pós-quânticos;
- `keystore`: guarda das chaves;
- `inventory`: varredura de criptografia;
- `tlscheck`: auditoria de TLS;
- `solutions`: os casos de mercado.

## 6. Suítes e agilidade (`pkg/suite`)

Uma **suíte** é uma receita completa de cifragem. O mangaba-pqc tem três:

1. **X-Wing:** ML-KEM-768 + X25519, nível 3. A mais rápida e a padrão de mercado.
2. **ML-KEM-1024 + P-384:** nível 5, só primitivas aprovadas pelo FIPS. Para saúde, governo e dados de longa vida.
3. **ML-KEM-768 + P-256:** nível 3, aprovada pelo FIPS.

Cada suíte tem um **estado** na política:

- **active:** pode cifrar e decifrar;
- **legacy:** só decifra (dado antigo continua legível, dado novo não usa mais);
- **disabled:** nem decifra.

É isso que permite migrar sem parar o sistema. Quando sair uma suíte nova, você
marca a antiga como *legacy*, recifra aos poucos e depois a desliga. A
`FIPSPolicy()` já vem com a suíte X-Wing desligada, porque o X25519 não é
aprovado pelo FIPS.

A suíte é recomendada por setor:

- **finanças:** X-Wing + perfil `general`;
- **saúde:** ML-KEM-1024 + P-384 + perfil `general`;
- **governo:** ML-KEM-1024 + P-384 + perfil `high-assurance`;
- **IoT:** X-Wing + perfil `constrained`.

O comando `mpqc recommend <setor>` mostra a recomendação.

**Para fixar:** agilidade é poder trocar o algoritmo sem reescrever o sistema e
sem perder o dado antigo.

## 7. O envelope híbrido (`pkg/envelope`)

O envelope cifra um dado para **um ou mais destinatários**:

1. Sorteia uma **chave de dados** (DEK) de 256 bits.
2. Cifra o conteúdo com **AES-256-GCM** usando essa chave.
3. Para cada destinatário, "embrulha" a chave de dados com **HPKE** (RFC 9180),
   usando a chave pública híbrida dele.
4. Junta tudo: cabeçalho (suíte + chaves embrulhadas) e corpo cifrado.

Por que separar chave e corpo? Porque assim é possível **re-embrulhar**
(`Rewrap`): adicionar ou remover destinatários, ou trocar a chave mestra, **sem
recifrar o arquivo inteiro**. Um arquivo de 8 GB é girado mexendo em poucos
kilobytes de cabeçalho.

Há ainda os **dados associados (AAD)**. São informações que não são secretas,
mas ficam "amarradas" ao cifrado, como o número do prontuário. Se alguém copiar
o cifrado do paciente A para o registro do paciente B, a decifragem falha.

Os testes mostram o rigor:

- **2.000 bits trocados ao acaso:** todos rejeitados;
- **estranhos e chave roubada:** não leem;
- **AAD errado:** falha.

**Para fixar:** o envelope é um cofre com várias chaves. Trocar quem tem chave
não exige abrir o cofre.

## 8. Assinaturas compostas (`pkg/sign`)

Uma assinatura composta junta duas ou três assinaturas independentes. Há quatro perfis:

- **general:** Ed25519 + ML-DSA-65. Uso geral.
- **constrained:** Ed25519 + ML-DSA-44. Assinaturas menores, para IoT.
- **high-assurance:** Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-128f. Três hipóteses
  matemáticas diferentes, para documentos de décadas.
- **pq-only:** só ML-DSA-65, para quando o clássico não for mais exigido.

Três regras de segurança:

1. **Todas** as componentes precisam ser válidas. A verificação não para na
   primeira falha, para não vazar informação por tempo.
2. Cada componente assina a mensagem **junto com o nome do perfil**. Isso
   impede o **ataque de remoção** (*stripping*): arrancar o Ed25519 e apresentar
   só o ML-DSA como se fosse uma assinatura pq-only.
3. Quem verifica **fixa o perfil esperado**. Um atacante não consegue rebaixar
   (*downgrade*) para um perfil mais fraco.

**Para fixar:** a assinatura composta só é válida se cada componente for
válida e se o conjunto vier no perfil que o verificador espera.

## 9. Certificados pós-quânticos (`pkg/pqx509`)

O pacote `crypto/x509` do Go ainda não emite certificados ML-DSA. O mangaba-pqc
preenche essa lacuna seguindo a **RFC 9881**:

- cria **AC raiz → AC intermediária → certificado final**;
- grava chaves privadas em **PKCS#8** (forma "semente", a mais compacta) e
  públicas em **SPKI**;
- valida a cadeia com restrições de caminho: um certificado final não pode emitir outro.

O teste mais importante é o de **interoperabilidade com o OpenSSL 3.6**. O
OpenSSL valida a cadeia que nós emitimos, assina com a nossa chave, e nós lemos
chaves e certificados gerados por ele. Isso prova que o formato segue o padrão.

```bash
mpqc cert ca --cn "Acme PQ Root" --level 87 --days 3650 --out root
mpqc cert issue --ca root --cn "Emissora" --intermediate --level 65 --out int
mpqc cert issue --ca int --cn api.acme.com --dns api.acme.com --level 44 --out leaf
mpqc cert verify --chain int.pem,root.pem leaf.pem
```

## 10. O cofre de chaves (`pkg/keystore`)

Regra de ouro: **nenhuma chave secreta fica em claro no disco**. Há dois modos de guarda:

- **Senha:** a chave é cifrada com AES-256-GCM. A chave de cifra vem da senha
  via PBKDF2-SHA256 com 600 mil iterações. A senha precisa ter pelo menos 12 caracteres.
- **HashiCorp Vault Transit:** quem embrulha é o Vault, que pode estar ligado a
  um **HSM**. A chave mestra nunca sai do Vault.

Outras proteções:

- os metadados (identificador, tipo, suíte, perfil) são amarrados ao cifrado, e
  quem trocar o perfil no arquivo JSON é pego;
- arquivos com permissão 0600, criados sem sobrescrever;
- identificadores validados, o que impede `../../etc/passwd`.

O comando `mpqc migrate-keys` move todas as chaves do modo senha para o Vault.
Outros KMS (AWS, Azure, GCP, PKCS#11) entram implementando uma interface de três
métodos.

## 11. Inventário criptográfico (`pkg/inventory`)

O `mpqc scan` procura criptografia vulnerável em:

- **código-fonte** de Go, Python, Java, C#, JavaScript/TypeScript, C/C++, Rust,
  PHP, Ruby, Kotlin e outras linguagens, além de arquivos de configuração;
- **certificados** (PEM), com tipo de chave e validade;
- **chaves privadas** esquecidas no repositório;
- **manifestos de dependência** (go.mod, package.json, pom.xml, requirements.txt…).

Cada achado ganha uma severidade:

- **crítica:** troca de chaves e cifragem clássicas, ou certificado que vale além de 2030;
- **alta:** assinaturas clássicas, hashes quebrados (MD5, SHA-1), chave privada no repositório;
- **média:** margens simétricas de 128 bits e bibliotecas só clássicas.

Há quatro formatos de saída:

- **Markdown**, para humanos;
- **JSON**, para automação;
- **CycloneDX 1.6 CBOM**, a "lista de materiais criptográficos" que auditorias pedem;
- **SARIF**, que aparece como alerta no GitHub e em outras ferramentas de CI.

Com `--fail-on critical` o comando sai com erro e **barra o merge** de código
que introduza criptografia vulnerável. É rápido: 600 mil linhas em 0,6 segundo.

## 12. Auditoria de TLS (`pkg/tlscheck`)

O `mpqc tls-check` conecta a um site e informa:

- a versão do TLS;
- o grupo de troca de chaves e se ele é **híbrido pós-quântico**;
- o tipo e a validade da chave do certificado.

Pela API, o comando recusa endereços internos (127.0.0.1, 10.x, 192.168.x…),
para que ninguém use o serviço para sondar a rede do cliente (proteção contra
*SSRF*).

# Parte III: Na prática

## 13. As soluções de mercado

**Finanças: ordens de pagamento assinadas.** Cada ordem leva:

- assinatura composta;
- carimbo de tempo;
- número único (*nonce*).

O verificador rejeita:

- ordem repetida (*replay*);
- ordem velha ou "do futuro";
- valor, favorecido ou moeda alterados;
- perfil rebaixado;
- assinante desconhecido.

Nos testes, 2.000 ordens foram verificadas por 16 processos simultâneos e
todas as reapresentações foram barradas.

**Saúde: prontuário com consentimento (LGPD).** Os campos sensíveis (CPF,
diagnóstico, medicação) são cifrados. Os campos de roteamento (número do
registro, hospital) ficam em claro, mas amarrados ao cifrado. O paciente pode
**compartilhar** o prontuário com uma nova clínica e **revogar** o acesso de um
médico. A seguradora não autorizada não lê.

**Governo: documentos de longa duração.** O documento recebe um resumo SHA3-512
e é assinado no perfil `high-assurance`, com três assinaturas de famílias
matemáticas diferentes. Qualquer byte alterado, ou mudança de finalidade,
assinante ou data no manifesto, invalida a assinatura.

**IoT: atualização de firmware (OTA).** O dispositivo confia em uma única chave
do fabricante e só instala se a versão for **maior** que a atual (anti-rollback),
o modelo for o dele e o hash da imagem conferir. O manifesto assinado cabe em
menos de 3 KB. Mil dispositivos simultâneos atualizaram nos testes.

**Nuvem: KMS com rotação e destruição.** Cada locatário tem um "chaveiro"
versionado:
- **girar a chave** só troca o cabeçalho dos objetos;
- **destruir uma versão antiga** torna os dados dela ilegíveis para sempre
  (*crypto-shredding*), o que atende ao pedido de eliminação da LGPD sem precisar
  achar cada cópia do arquivo.

## 14. Usando a API

Suba o servidor:

```bash
export MPQC_API_KEYS=$(openssl rand -hex 24)
export MPQC_VAULT_ADDR=https://vault.interno:8200 MPQC_VAULT_TOKEN=... MPQC_VAULT_KEY=mangaba-pqc
mpqc serve --addr :8443 --tls-cert cert.pem --tls-key key.pem --fips
```

E chame de qualquer linguagem (dados binários em base64):

```bash
curl -H "Authorization: Bearer $KEY" -d '{"kid":"banco","kind":"sig","profile":"general"}' https://pqc/v1/keys
curl -H "Authorization: Bearer $KEY" -d '{"kid":"banco","message":"cGFnYXIgMTAw"}' https://pqc/v1/sign
```

O arquivo `api/openapi.yaml` gera clientes prontos para Java, .NET, Node e
Python. O servidor aceita só TLS 1.3 com grupos híbridos e registra auditoria
em JSON **sem** o conteúdo das mensagens.

## 15. Como sabemos que funciona

A tabela resume as evidências (todas reproduzíveis com `make`):

| Verificação | Resultado |
|---|---|
| Testes (64 funções, 82 casos) | todos passam |
| Detector de concorrência (`-race`) | passa |
| Modo FIPS 140-3 (módulo v1.26.0) | passa |
| Interoperabilidade com OpenSSL 3.6 | passa |
| Fuzzing (envelope, assinatura, formato) | sem falhas |
| govulncheck (vulnerabilidades conhecidas) | nenhuma |

E o desempenho, medido num Apple M5:

| Operação | Tempo |
|---|---|
| Cifrar 4 KB (X-Wing) | 0,15 ms |
| Assinar / verificar (Ed25519 + ML-DSA-65) | 0,79 / 0,20 ms |
| Verificações por segundo, 10 núcleos | ~29.600 |
| Ordem de pagamento completa | 1,0 ms |
| Varredura de 600 mil linhas | 0,6 s |

## 16. O que vender e o que ainda depende de terceiros

**Pronto para oferecer:**

1. **Diagnóstico de prontidão quântica:** inventário + CBOM + auditoria de TLS + plano de migração.
2. **Implantação** da API e do cofre (Vault) no datacenter do cliente.
3. **Soluções por setor:** pagamentos, prontuário, documentos, firmware, KMS.
4. **Portão de CI** que impede regressão criptográfica.

**O que código não resolve:**

- **Auditoria independente** por empresa especializada, recomendada antes de uso regulado.
- **Certificado FIPS 140-3:** o módulo v1.0.0 do Go é certificado; o v1.26.0
  (com ML-DSA) está em processo. Confira o status antes de prometer em contrato.
- **ICP-Brasil:** ainda não tem algoritmos pós-quânticos. Mantenha a assinatura
  ICP e acrescente a pós-quântica em paralelo.
- **Contratos, SLA e suporte.**

## 17. Glossário rápido

- **AAD:** dado associado; não é secreto, mas fica amarrado ao cifrado.
- **CBOM:** lista de materiais criptográficos (CycloneDX).
- **DEK:** chave de dados, sorteada para cada arquivo.
- **FIPS 140-3:** norma americana que valida módulos criptográficos.
- **HPKE:** padrão IETF para cifrar com chave pública (RFC 9180).
- **HSM:** hardware que guarda chaves sem deixá-las sair.
- **KEM:** mecanismo de encapsulamento de chave.
- **Nonce:** número usado uma única vez.
- **Reticulado (lattice):** estrutura matemática por trás do ML-KEM e do ML-DSA.
- **SSRF:** ataque que usa um servidor para acessar a rede interna.

---

*Copyright © 2026 Mangaba AI (Dheiver Santos). Todos os direitos reservados.*

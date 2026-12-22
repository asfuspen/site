# Guia do repositório

Site pessoal de Alessandro Ferreira sobre cibersegurança, em português do Brasil. Hugo 0.165 extended com design próprio, sem tema externo: os modelos ficam em `layouts/`, os estilos em `assets/css/main.css` e os scripts em `assets/js/main.js`. Palestras e projetos são listados a partir de `data/palestras.yaml` e `data/projetos.yaml`. O objetivo do conteúdo é construir um histórico de contribuições para o programa Microsoft MVP na categoria Security.

## Regras para posts

- Cada post fica em `content/posts/<slug>/index.md`, com slug em minúsculas, sem acentos e com hífens.
- Front matter obrigatório: `title`, `date`, `draft`, `description`, `summary`, `categories`, `tags`, `nivel` (`iniciante`, `intermediario` ou `avancado`). Opcionais: `mitre` para o mapa ATT&CK, no formato `- { tatica: "TA0006", tecnica: "T1110.003", nome: "Password Spraying" }` com identificadores e nomes oficiais conferidos em attack.mitre.org (a tática precisa existir em `data/mitre.yaml`, que segue a matriz atual de 15 táticas); `series: ["Nome da série"]` para posts em sequência, `featured: true` para destacar na página inicial e `revisado: AAAA-MM-DD` quando o artigo for conferido de novo contra as fontes que mudaram (tira o aviso de fonte alterada).
- O site é bilíngue. Todo post tem a versão em português em `index.md` e a tradução em inglês em `index.en.md`, na mesma pasta, com o mesmo `date`, `nivel` e código. Traduza título, descrição, resumo, categorias, tags e texto.
- Consultas KQL reutilizáveis também entram na biblioteca, com um arquivo por consulta em `data/kql/<id>.yaml` (campos `id`, `ordem`, `titulo`, `title_en`, `descricao`, `desc_en`, `produto`, `tabela`, `tags`, `mitre`, `query`). O nome do arquivo é o `id`. Em `ordem`, use a data do post no formato `AAAAMMDD` (por exemplo `20261115`), para a consulta nova entrar no fim da lista. Campos opcionais: `post` (slug do artigo que explica a consulta, para ligar as duas páginas) e `data` (`AAAA-MM-DD`, só para consultas antigas cujo `ordem` não é uma data). Cada arquivo gera uma página própria em `/kql/<id>/` por meio de `content/kql/_content.gotmpl`. Para a tabela virar link, acrescente a página de referência dela em `data/tabelas.yaml`, depois de abrir e conferir a página. Nunca edite o arquivo de outra consulta para acrescentar a sua. Só inclua tabelas e colunas confirmadas na documentação oficial.
- Posts novos entram sempre por pull request, nunca direto na `main`. O Alessandro revisa e aprova antes de publicar.
- Escreva em português do Brasil, em tom técnico e direto, para profissionais de TI e segurança.
- Foco no ecossistema de segurança da Microsoft: Defender XDR, Sentinel, Entra ID, Purview, Intune, Azure. Temas gerais de segurança são bem-vindos quando têm aplicação prática.
- Estrutura sugerida: introdução com o problema, contexto, passo a passo ou análise, conclusão e referências.
- Toda afirmação factual precisa de fonte. Inclua a seção Referências com links para a documentação oficial (learn.microsoft.com) ou fontes primárias. Não invente comandos, cmdlets, nomes de tabelas, números de CVE nem estatísticas. Se não for possível confirmar algo, deixe fora.
- Abra e leia cada página citada antes de escrever. Só afirme o que estiver no texto da fonte, e diga no artigo quando um número é ponto de partida seu e não valor oficial. Consultas que não foram executadas em ambiente real ficam com um marcador para o Alessandro validar.
- Nomes de colunas calculadas e variáveis nas consultas ficam em inglês, porque o mesmo código aparece nas duas versões do site.
- Não repita um tema que já existe em `content/posts/`.
- Para escolher o tema e encontrar referências, consulte `FONTES.md`. Fontes de pauta (notícias, blogs, redes sociais) servem para descobrir assuntos; o fato só entra no post depois de confirmado em fonte primária, e links da seção "Não conferidos" não podem ser citados.
- Blocos de código devem declarar a linguagem (`kql`, `powershell`, `bash`).
- Textos da interface ficam em `i18n/pt-br.yaml` e `i18n/en.yaml`. Ao criar um texto novo em um modelo, adicione a chave nos dois arquivos.
- Não escreva na primeira pessoa experiências que o Alessandro não teve. Deixe marcadores `<!-- Alessandro: acrescente aqui sua experiência -->` onde um relato pessoal enriqueceria o texto.

## Estilo: o site não pode parecer gerado por IA

- Título do post em frase direta, sem a fórmula "Tema: item, item e item". Varie o formato entre um post e outro e compare com os títulos já publicados antes de escolher.
- Não repita o mesmo esqueleto em todo post. A seção "Conclusão" é opcional: termine onde o assunto termina, sem resumo do que acabou de ser dito e sem frase de efeito.
- Sem travessão, sem trios por reflexo ("rápido, simples e seguro"), sem "não é X, é Y", sem palavras de enchimento como "crucial", "robusto", "fundamental", "vale destacar", "em resumo".
- Negrito só em termo que o leitor vai procurar na página, nunca para dar ênfase.
- Lista só para itens paralelos. Explicação e raciocínio ficam em parágrafo.
- No visual: nada de rótulo decorativo acima de título, seta em link, capa abstrata gerada, contador de números, animação de entrada ou bloco de chamada com gradiente. A página inicial é o nome do autor e a lista de artigos.

## Fontes conferidas

`scripts/fontes.py` abre todas as páginas de learn.microsoft.com citadas em `content/posts` e grava o estado em `data/fontes.json` e o texto lido em `fontes/textos/`. A rotina `.github/workflows/fontes.yml` roda todo dia e abre um pull request quando alguma página muda. O artigo mostra um aviso quando uma fonte mudou depois da data de revisão (`revisado` ou, sem ele, `date`). Depois de criar um post novo, rode `python3 scripts/fontes.py` para incluir as fontes dele.

## Consultas testadas

`scripts/testar_kql.py` roda cada consulta de `data/kql/` que tem um arquivo `testes/kql/<id>.json` no emulador do Kusto (contêiner `mcr.microsoft.com/azuredataexplorer/kustainer-linux`, sem conta Azure) e grava o resultado em `data/kql_testes.json`, que aparece na página da consulta. O arquivo de teste traz as tabelas só com as colunas que a consulta usa, com os tipos da página de referência da tabela, linhas fictícias marcadas em `_grupo` (ataque ou ruído, horário em minutos a partir de três horas atrás), `deve_aparecer` e `nao_deve_aparecer`. Use Contoso e IPs de documentação (RFC 5737). O teste roda no pull request, que falha se a consulta falhar, e na publicação diária do site. Ao criar uma consulta nova, crie o teste dela.

## Verificação

Antes de abrir um pull request, rode `hugo --gc --minify --buildDrafts` e confirme que o build passa.

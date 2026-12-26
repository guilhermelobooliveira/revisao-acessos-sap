# Revisor didático de acessos fictícios

Projeto de portfólio para demonstrar, de forma **local e offline**, uma revisão simples de atribuições de permissões inspirada em conceitos de SAP Security. O programa lê um CSV sintético, aplica regras declaradas em JSON e apresenta possíveis permissões sensíveis e combinações fictícias de conflito.

> **Escopo e ressalva:** este é um exercício didático com identificadores, pessoas, funções e regras inventados. Não se conecta ao SAP, não interpreta roles reais, não implementa controles de SAP e não declara conformidade com SAP, auditorias, SoD ou qualquer norma. Os achados são alertas produzidos exclusivamente pelas regras configuradas neste repositório; devem ser revistos por pessoas responsáveis antes de qualquer uso fora da demonstração.

## O que demonstra

- Leitura e validação de CSV e JSON com a biblioteca padrão do Python.
- Regras configuráveis para permissões sensíveis e pares de permissões que o exemplo considera conflitantes.
- Consolidação por identificador de usuário, evitando conflito falso entre pessoas diferentes.
- Relatório legível no terminal ou em JSON, com severidade, usuário, permissões e funções de exemplo.
- Testes automatizados com `unittest`, sem dependências externas.

## Requisitos e execução

- Python 3.10 ou superior.
- Nenhuma instalação de pacote: o projeto usa somente a biblioteca padrão.
- Não requer rede, credenciais nem conexão SAP.

Na pasta deste projeto, execute:

```bash
python3 revisao_acessos.py
```

O comando usa por padrão `dados/acessos_demo.csv` e `config/regras_demo.json`. Para escolher outros arquivos locais:

```bash
python3 revisao_acessos.py --input caminho/acessos.csv --rules caminho/regras.json
```

Saída em JSON:

```bash
python3 revisao_acessos.py --format json
```

Valide a suíte de testes:

```bash
python3 -m unittest discover -s tests -v
```

O programa retorna código `0` quando consegue analisar os arquivos, mesmo que encontre alertas; retorna `2` e mostra uma mensagem de erro quando os dados ou regras não podem ser lidos/validados. A presença de achados é informação para revisão, não falha de execução.

## Exemplo de saída

Com os arquivos de demonstração incluídos:

```text
REVISOR DIDÁTICO DE ACESSOS — DEMONSTRAÇÃO FICTÍCIA
======================================================
Usuários: 4 | Atribuições únicas: 6 | Achados: 3
Severidade: critica=1, alta=2, media=0, baixa=0

[CRITICA] conflito_de_funcoes — regra REGRA-DEMO-002
  Usuário: Ana Exemplo (USR-DEMO-001)
  Permissões: Z_DEMO_VENDOR_CREATE, Z_DEMO_VENDOR_PAY
  Funções: ROLE-DEMO-CADASTRO, ROLE-DEMO-FINANCEIRO
  Observação: Combinação sintética de cadastro e pagamento de fornecedor; avaliar segregação de atividades no exemplo.

[ALTA] permissao_sensivel — regra REGRA-DEMO-001
  Usuário: Caio Exemplo (USR-DEMO-002)
  Permissões: Z_DEMO_USER_ADMIN
  Funções: ROLE-DEMO-ADMIN
  Observação: Permissão sintética de administração de usuários; revisar necessidade e escopo no cenário de demonstração.

[ALTA] permissao_sensivel — regra REGRA-DEMO-001
  Usuário: Davi Exemplo (USR-DEMO-004)
  Permissões: Z_DEMO_USER_ADMIN
  Funções: ROLE-DEMO-ADMIN
  Observação: Permissão sintética de administração de usuários; revisar necessidade e escopo no cenário de demonstração.

NOTA: resultado didático; valide contexto e regras com responsáveis. Sem conexão com SAP.
```

## Formato dos arquivos

O CSV precisa ter estes cabeçalhos (uma linha por atribuição):

```csv
user_id,user_name,role_id,role_name,permission
```

O arquivo de regras JSON aceita `sensitive_permissions` (permissão exata) e `conflicts` (par de permissões exatas). Cada regra declara `id`, `severity` (`critica`, `alta`, `media` ou `baixa`) e `reason`; uma regra de permissão sensível também informa `permission`, e uma de conflito informa `permission_a` e `permission_b`. Exemplo:

```json
{
  "sensitive_permissions": [
    {"id": "DEMO-SENS-01", "permission": "Z_DEMO_USER_ADMIN", "severity": "alta", "reason": "Revisar no exemplo."}
  ],
  "conflicts": [
    {"id": "DEMO-CONFL-01", "permission_a": "Z_DEMO_VENDOR_CREATE", "permission_b": "Z_DEMO_VENDOR_PAY", "severity": "critica", "reason": "Combinação fictícia para demonstração."}
  ]
}
```

As comparações de permissões são exatas, sem curingas ou interpretação semântica. O código não tenta descobrir se uma regra é adequada ao ambiente; a qualidade e o significado das regras são responsabilidade de quem as configurar.

## Privacidade e uso seguro

Os dados fornecidos neste repositório são sintéticos. O programa não faz chamadas de rede nem envia arquivos, mas os dados carregados são exibidos no relatório local. **Não use dados pessoais, identificadores de colaboradores, clientes, fornecedores, conteúdo confidencial ou exportações reais de sistemas.** Para uma demonstração pública, mantenha apenas dados inventados. Antes de adaptar o exercício a outro contexto, obtenha autorização e faça uma avaliação de segurança e privacidade apropriada.

## Limitações conhecidas

- Não lê nem importa roles, perfis, usuários ou logs do SAP.
- Não consulta autorizações efetivas, objetos de autorização, transações, validade temporal, herança, escopo organizacional ou controles compensatórios.
- Não verifica criticidade real, falso positivo/negativo, contexto do processo ou adequação de uma regra.
- Não substitui revisão especializada, ferramenta de governança de acessos, auditoria, política interna ou avaliação de conformidade.

## Transparência

Projeto demonstrativo criado com assistência de IA. A inclusão no portfólio não deve ser interpretada como declaração de domínio profissional de Python, SAP Security ou implementação de controles produtivos.

#!/usr/bin/env python3
"""Revisor didático offline de acessos fictícios, sem integração com SAP."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

COLUNAS_OBRIGATORIAS = ("user_id", "user_name", "role_id", "role_name", "permission")
SEVERIDADES = {"critica", "alta", "media", "baixa"}
ORDEM_SEVERIDADE = {"critica": 0, "alta": 1, "media": 2, "baixa": 3}


def carregar_regras(caminho: Path) -> dict[str, list[dict[str, Any]]]:
    """Carrega e valida regras declarativas em JSON; não há regras embutidas."""
    try:
        regras = json.loads(caminho.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON de regras inválido: {exc}") from exc

    if not isinstance(regras, dict):
        raise ValueError("A raiz do arquivo de regras deve ser um objeto JSON.")

    normalizadas: dict[str, list[dict[str, Any]]] = {}
    for chave in ("sensitive_permissions", "conflicts"):
        itens = regras.get(chave, [])
        if not isinstance(itens, list):
            raise ValueError(f"'{chave}' deve ser uma lista.")
        normalizadas[chave] = []
        for indice, item in enumerate(itens, start=1):
            if not isinstance(item, dict):
                raise ValueError(f"'{chave}' item {indice} deve ser um objeto.")
            campos = {"id", "severity", "reason"}
            campos |= {"permission"} if chave == "sensitive_permissions" else {"permission_a", "permission_b"}
            faltantes = campos - item.keys()
            if faltantes:
                raise ValueError(f"'{chave}' item {indice}: campos ausentes: {', '.join(sorted(faltantes))}.")
            if not all(isinstance(item[campo], str) and item[campo].strip() for campo in campos):
                raise ValueError(f"'{chave}' item {indice}: todos os campos devem ser textos não vazios.")
            if item["severity"] not in SEVERIDADES:
                raise ValueError(f"'{chave}' item {indice}: severidade deve ser uma de {', '.join(sorted(SEVERIDADES))}.")
            if chave == "conflicts" and item["permission_a"] == item["permission_b"]:
                raise ValueError(f"'{chave}' item {indice}: permission_a e permission_b devem ser diferentes.")
            normalizadas[chave].append({campo: item[campo].strip() for campo in campos})
    return normalizadas


def carregar_acessos(caminho: Path) -> list[dict[str, str]]:
    """Lê CSV UTF-8 e falha de forma explícita diante de dados incompletos."""
    try:
        with caminho.open("r", encoding="utf-8-sig", newline="") as arquivo:
            leitor = csv.DictReader(arquivo)
            if leitor.fieldnames is None:
                raise ValueError("CSV vazio: cabeçalho não encontrado.")
            faltantes = set(COLUNAS_OBRIGATORIAS) - set(leitor.fieldnames)
            if faltantes:
                raise ValueError(f"Cabeçalhos ausentes no CSV: {', '.join(sorted(faltantes))}.")
            linhas: list[dict[str, str]] = []
            for numero, linha in enumerate(leitor, start=2):
                if linha is None or all(valor is None or not valor.strip() for valor in linha.values()):
                    continue
                if None in linha:
                    raise ValueError(f"Linha {numero}: há mais valores que cabeçalhos no CSV.")
                registro = {coluna: (linha.get(coluna) or "").strip() for coluna in COLUNAS_OBRIGATORIAS}
                vazios = [coluna for coluna, valor in registro.items() if not valor]
                if vazios:
                    raise ValueError(f"Linha {numero}: campos obrigatórios vazios: {', '.join(vazios)}.")
                linhas.append(registro)
    except UnicodeDecodeError as exc:
        raise ValueError("O CSV precisa estar codificado em UTF-8.") from exc
    except csv.Error as exc:
        raise ValueError(f"Não foi possível interpretar o CSV: {exc}") from exc

    if not linhas:
        raise ValueError("O CSV não contém registros de acesso.")
    return linhas


def analisar(registros: list[dict[str, str]], regras: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Aplica somente as regras fictícias configuradas, por usuário."""
    usuarios: dict[str, dict[str, Any]] = {}
    atribuicoes = set()
    for registro in registros:
        uid = registro["user_id"]
        atual = usuarios.setdefault(uid, {"name": registro["user_name"], "permissions": set(), "roles": defaultdict(set)})
        if atual["name"] != registro["user_name"]:
            raise ValueError(f"O identificador de usuário '{uid}' aparece com nomes diferentes.")
        atual["permissions"].add(registro["permission"])
        atual["roles"][registro["permission"]].add(registro["role_id"])
        atribuicoes.add((uid, registro["role_id"], registro["permission"]))

    achados: list[dict[str, Any]] = []
    for uid, usuario in usuarios.items():
        for regra in regras["sensitive_permissions"]:
            perm = regra["permission"]
            if perm in usuario["permissions"]:
                achados.append({
                    "id_regra": regra["id"], "tipo": "permissao_sensivel",
                    "severidade": regra["severity"], "user_id": uid,
                    "user_name": usuario["name"], "permissoes": [perm],
                    "role_ids": sorted(usuario["roles"][perm]), "descricao": regra["reason"],
                })
        for regra in regras["conflicts"]:
            a, b = regra["permission_a"], regra["permission_b"]
            if a in usuario["permissions"] and b in usuario["permissions"]:
                roles = usuario["roles"][a] | usuario["roles"][b]
                achados.append({
                    "id_regra": regra["id"], "tipo": "conflito_de_funcoes",
                    "severidade": regra["severity"], "user_id": uid,
                    "user_name": usuario["name"], "permissoes": [a, b],
                    "role_ids": sorted(roles), "descricao": regra["reason"],
                })

    achados.sort(key=lambda a: (ORDEM_SEVERIDADE[a["severidade"]], a["user_id"], a["id_regra"]))
    contagem_severidade = Counter(item["severidade"] for item in achados)
    return {
        "aviso": "Demonstração didática com dados e regras fictícios; não é validação SAP nem parecer de conformidade.",
        "resumo": {
            "usuarios": len(usuarios), "atribuicoes_unicas": len(atribuicoes),
            "achados": len(achados),
            "por_severidade": {nivel: contagem_severidade.get(nivel, 0) for nivel in ("critica", "alta", "media", "baixa")},
        },
        "achados": achados,
    }


def formatar_texto(relatorio: dict[str, Any]) -> str:
    resumo = relatorio["resumo"]
    linhas = [
        "REVISOR DIDÁTICO DE ACESSOS — DEMONSTRAÇÃO FICTÍCIA",
        "=" * 54,
        f"Usuários: {resumo['usuarios']} | Atribuições únicas: {resumo['atribuicoes_unicas']} | Achados: {resumo['achados']}",
        "Severidade: " + ", ".join(f"{nivel}={quantidade}" for nivel, quantidade in resumo["por_severidade"].items()),
        "",
    ]
    if not relatorio["achados"]:
        linhas.append("Nenhum achado pelas regras fictícias configuradas.")
    for item in relatorio["achados"]:
        linhas.extend([
            f"[{item['severidade'].upper()}] {item['tipo']} — regra {item['id_regra']}",
            f"  Usuário: {item['user_name']} ({item['user_id']})",
            f"  Permissões: {', '.join(item['permissoes'])}",
            f"  Funções: {', '.join(item['role_ids'])}",
            f"  Observação: {item['descricao']}",
            "",
        ])
    linhas.append("NOTA: resultado didático; valide contexto e regras com responsáveis. Sem conexão com SAP.")
    return "\n".join(linhas)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Revisa acessos sintéticos usando regras JSON configuráveis.")
    parser.add_argument("--input", type=Path, default=Path("dados/acessos_demo.csv"), help="CSV de atribuições (padrão: dados/acessos_demo.csv)")
    parser.add_argument("--rules", type=Path, default=Path("config/regras_demo.json"), help="JSON de regras (padrão: config/regras_demo.json)")
    parser.add_argument("--format", choices=("texto", "json"), default="texto", help="Formato da saída")
    args = parser.parse_args(argv)
    try:
        relatorio = analisar(carregar_acessos(args.input), carregar_regras(args.rules))
    except (OSError, ValueError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(relatorio, ensure_ascii=False, indent=2))
    else:
        print(formatar_texto(relatorio))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

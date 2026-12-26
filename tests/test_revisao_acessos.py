import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import revisao_acessos as app


RAIZ = Path(__file__).resolve().parents[1]
REGRAS = {
    "sensitive_permissions": [
        {"id": "SENS-01", "permission": "Z_DEMO_ADMIN", "severity": "alta", "reason": "Regra sintética."}
    ],
    "conflicts": [
        {"id": "CONFL-01", "permission_a": "Z_DEMO_CREATE", "permission_b": "Z_DEMO_PAY", "severity": "critica", "reason": "Par sintético."}
    ],
}


def registro(usuario, permissao, role="ROLE-DEMO"):
    return {
        "user_id": usuario,
        "user_name": f"Pessoa {usuario}",
        "role_id": role,
        "role_name": "Função fictícia",
        "permission": permissao,
    }


class TesteRevisaoAcessos(unittest.TestCase):
    def test_permissao_sensivel_cria_achado(self):
        resultado = app.analisar([registro("U-1", "Z_DEMO_ADMIN")], REGRAS)
        self.assertEqual(resultado["resumo"]["achados"], 1)
        self.assertEqual(resultado["achados"][0]["tipo"], "permissao_sensivel")
        self.assertEqual(resultado["achados"][0]["severidade"], "alta")

    def test_conflito_detectado_dentro_do_mesmo_usuario(self):
        linhas = [registro("U-1", "Z_DEMO_CREATE", "ROLE-A"), registro("U-1", "Z_DEMO_PAY", "ROLE-B")]
        resultado = app.analisar(linhas, REGRAS)
        self.assertEqual(resultado["resumo"]["achados"], 1)
        achado = resultado["achados"][0]
        self.assertEqual(achado["tipo"], "conflito_de_funcoes")
        self.assertEqual(achado["role_ids"], ["ROLE-A", "ROLE-B"])

    def test_nao_combina_permissoes_de_usuarios_diferentes(self):
        linhas = [registro("U-1", "Z_DEMO_CREATE"), registro("U-2", "Z_DEMO_PAY")]
        self.assertEqual(app.analisar(linhas, REGRAS)["resumo"]["achados"], 0)

    def test_deduplica_atribuicoes_iguais(self):
        linha = registro("U-1", "Z_DEMO_ADMIN")
        resultado = app.analisar([linha, linha.copy()], REGRAS)
        self.assertEqual(resultado["resumo"]["atribuicoes_unicas"], 1)
        self.assertEqual(resultado["resumo"]["achados"], 1)

    def test_retorna_relatorio_sem_achados(self):
        resultado = app.analisar([registro("U-1", "Z_DEMO_VIEW")], REGRAS)
        texto = app.formatar_texto(resultado)
        self.assertEqual(resultado["resumo"]["achados"], 0)
        self.assertIn("Nenhum achado", texto)

    def test_rejeita_csv_com_coluna_obrigatoria_ausente(self):
        with tempfile.TemporaryDirectory() as pasta:
            caminho = Path(pasta) / "ruim.csv"
            caminho.write_text("user_id,user_name\nU-1,Exemplo\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Cabeçalhos ausentes"):
                app.carregar_acessos(caminho)

    def test_rejeita_severidade_de_regra_desconhecida(self):
        with tempfile.TemporaryDirectory() as pasta:
            caminho = Path(pasta) / "regras.json"
            caminho.write_text(json.dumps({
                "sensitive_permissions": [{"id": "X", "permission": "P", "severity": "urgente", "reason": "x"}]
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "severidade"):
                app.carregar_regras(caminho)

    def test_cli_json_com_dados_de_exemplo(self):
        processo = subprocess.run(
            [sys.executable, "revisao_acessos.py", "--format", "json"],
            cwd=RAIZ, capture_output=True, text=True, check=False,
        )
        self.assertEqual(processo.returncode, 0, processo.stderr)
        relatorio = json.loads(processo.stdout)
        self.assertEqual(relatorio["resumo"]["usuarios"], 4)
        self.assertEqual(relatorio["resumo"]["atribuicoes_unicas"], 6)
        self.assertEqual(relatorio["resumo"]["achados"], 3)
        self.assertIn("fictícios", relatorio["aviso"])


if __name__ == "__main__":
    unittest.main()

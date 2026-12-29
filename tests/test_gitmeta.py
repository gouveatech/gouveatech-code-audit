# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Testes do `gtaudit git-meta` (v1.1.0). Repositórios Git sintéticos em pastas temporárias;
caracteres especiais montados com chr()."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gtaudit.cli import run  # noqa: E402
from gtaudit.gitmeta import trailers  # noqa: E402

OWNER = "dono@example.invalid"
OTHER = "outra.pessoa@example.invalid"
BOT = "bot@example.invalid"
ZWSP = chr(0x200B)
TAGS = "".join(chr(0xE0000 + ord(c)) for c in "run this")
POLICY = {"git": {"allowed_identities": [f"Dono <{OWNER}>"], "allowed_coauthors": []}}


def cli_json(*args: str) -> tuple[int, dict]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = run([*args, "--format", "json"])
    return code, json.loads(buf.getvalue())


@unittest.skipUnless(shutil.which("git"), "git ausente")
class GitMetaTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="gtaudit-meta-")
        self.dir = Path(self._tmp.name)
        self._cwd = os.getcwd()
        os.chdir(self.dir)
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "user.name", "Dono")
        self.git("config", "user.email", OWNER)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def git(self, *args, env=None, check=True):
        r = subprocess.run(["git", *args], cwd=self.dir, capture_output=True, env=env)
        if check and r.returncode != 0:
            raise AssertionError(r.stderr.decode("utf-8", "replace"))
        return r

    def commit(self, message: str, *, author: str = OWNER, committer: str = OWNER, name: str = "x.txt"):
        (self.dir / name).write_text(message[:20] + str(len(list(self.dir.iterdir()))), encoding="utf-8")
        self.git("add", name)
        msg = self.dir.parent / f"{self.dir.name}-msg.txt"
        with open(msg, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(message)
        env = dict(os.environ, GIT_AUTHOR_NAME="A", GIT_AUTHOR_EMAIL=author,
                   GIT_COMMITTER_NAME="C", GIT_COMMITTER_EMAIL=committer)
        self.git("commit", "-q", "--no-verify", "-F", str(msg), env=env)
        msg.unlink()

    def policy(self, data=None):
        (self.dir / ".gtaudit.json").write_text(json.dumps(data or POLICY), encoding="utf-8")

    def kinds(self, doc):
        return sorted((f["kind"], f["severity"]) for f in doc["findings"] if not f["suppressed"])

    # --- casos ---------------------------------------------------------------------------------
    def test_historico_limpo_com_politica(self):
        self.policy()
        self.commit("feat: primeira\n\nCorpo da mensagem com acentuação.\n")
        self.commit("fix: segunda\n")
        code, doc = cli_json("git-meta", "--range", "HEAD")
        self.assertEqual((code, doc["findings"], doc["commits_checked"]), (0, [], 2))
        self.assertTrue(doc["policy_configured"])

    def test_autor_e_committer_inesperados(self):
        self.policy()
        self.commit("feat: externo\n", author=OTHER, committer=BOT)
        code, doc = cli_json("git-meta", "--range", "HEAD")
        self.assertEqual(code, 1)
        self.assertEqual(self.kinds(doc), [("unexpected_author", "high"), ("unexpected_committer", "high")])

    def test_reproducible_git_metadata_report(self):
        self.policy()
        self.commit("feat: synthetic\n", author=OTHER)
        args = ("git-meta", "--range", "HEAD", "--lang", "en", "--reproducible")
        expected = cli_json(*args)
        self.assertEqual(expected, cli_json(*args, "--config", str(self.dir / ".gtaudit.json")))
        code, doc = expected
        self.assertEqual((code, doc["exit_code"], doc["commits_checked"]), (1, 1, 1))
        self.assertNotIn("generated_at", doc)
        self.assertIn("configuration: .gtaudit.json", doc["notes"])
        self.assertIn("generated_at", cli_json("git-meta", "--range", "HEAD")[1])

    def test_coautoria_com_e_sem_politica(self):
        self.commit(f"feat: x\n\nCorpo.\n\nCo-authored-by: Assistente <{BOT}>\n")
        code, doc = cli_json("git-meta", "--range", "HEAD")  # sem política: metadado legítimo, só info
        self.assertEqual((code, self.kinds(doc)), (0, [("unauthorized_coauthor", "info")]))
        self.assertFalse(doc["policy_configured"])
        self.policy()
        code, doc = cli_json("git-meta", "--range", "HEAD")
        self.assertEqual((code, self.kinds(doc)), (1, [("unauthorized_coauthor", "high")]))
        line = doc["findings"][0]["line"]
        self.assertEqual(line, 5)
        allowed = {"git": {"allowed_identities": [OWNER], "allowed_coauthors": ["*@example.invalid"]}}
        self.policy(allowed)
        self.assertEqual(cli_json("git-meta", "--range", "HEAD")[1]["findings"], [])

    def test_signed_off_by(self):
        self.policy()
        self.commit(f"fix: y\n\nSigned-off-by: Dono <{OWNER}>\nSigned-off-by: Outro <{OTHER}>\n")
        code, doc = cli_json("git-meta", "--range", "HEAD")
        self.assertEqual(self.kinds(doc), [("unauthorized_signoff", "high")])
        self.assertIn(OTHER, doc["findings"][0]["snippet"])

    def test_trailer_fora_do_bloco_final_nao_conta(self):
        self.assertEqual(trailers(f"Co-authored-by: X <{BOT}>\n"), [])  # mensagem de um parágrafo só
        self.assertEqual(trailers(f"t\n\nCo-authored-by: X <{BOT}>\n\nTexto final.\n"), [])

    def test_assinatura_obrigatoria(self):
        self.policy({"git": {"allowed_identities": [OWNER], "require_signed": True}})
        self.commit("feat: sem assinatura\n")
        code, doc = cli_json("git-meta", "--range", "HEAD")
        self.assertEqual((code, self.kinds(doc)), (1, [("unsigned_commit", "high")]))
        self.policy()  # sem require_signed: commit sem assinatura é normal
        self.assertEqual(cli_json("git-meta", "--range", "HEAD")[1]["findings"], [])

    def test_caracteres_ocultos_na_mensagem(self):
        self.commit(f"feat: ajuste{ZWSP} de layout\n\nVeja o README{TAGS}.\n")
        code, doc = cli_json("git-meta", "--range", "HEAD")
        found = {(f["kind"], f["severity"], f["line"], f["context"]) for f in doc["findings"]}
        self.assertIn(("zero_width", "medium", 1, "commit_message"), found)
        self.assertIn(("unicode_tag", "critical", 3, "commit_message"), found)
        self.assertEqual(code, 1)
        tag = next(f for f in doc["findings"] if f["kind"] == "unicode_tag")
        self.assertEqual(tag["decoded"], "run this")

    def test_intervalo(self):
        self.policy()
        self.commit("feat: antigo\n", author=OTHER)
        base = self.git("rev-parse", "HEAD").stdout.decode().strip()
        self.commit("feat: novo\n")
        code, doc = cli_json("git-meta", "--range", f"{base}..HEAD")
        self.assertEqual((code, doc["commits_checked"], doc["findings"]), (0, 1, []))
        code, doc = cli_json("git-meta", "--range", "HEAD")
        self.assertEqual((code, doc["commits_checked"]), (1, 2))

    def test_arquivo_de_mensagem_para_commit_msg(self):
        self.policy()
        self.commit("inicial\n")
        msg = self.dir / "MSG.txt"
        msg.write_text(f"feat: z\n\nCo-authored-by: Bot <{BOT}>\n# comentário ignorado: Co-authored-by: Y <{OTHER}>\n",
                       encoding="utf-8")
        code, doc = cli_json("git-meta", "--message-file", str(msg))
        self.assertEqual((code, self.kinds(doc), doc["commits_checked"]), (1, [("unauthorized_coauthor", "high")], 1))
        msg.write_text("feat: z\n\nCorpo limpo.\n", encoding="utf-8")
        self.assertEqual(cli_json("git-meta", "--message-file", str(msg))[0], 0)

    def test_somente_leitura(self):
        self.policy()
        self.commit("feat: a\n")
        self.commit(f"feat: b\n\nCo-authored-by: X <{BOT}>\n", author=OTHER)
        state = lambda: (self.git("rev-parse", "HEAD").stdout, self.git("for-each-ref").stdout,
                         self.git("status", "--porcelain").stdout, self.git("stash", "list").stdout)
        before = state()
        cli_json("git-meta", "--range", "HEAD")
        cli_json("git-meta")
        self.assertEqual(before, state())

    def test_fora_de_repositorio(self):
        with tempfile.TemporaryDirectory() as other, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run(["git-meta", other]), 2)

    def test_politica_invalida(self):
        (self.dir / ".gtaudit.json").write_text(json.dumps({"git": {"allowed_identities": "nao-e-lista"}}), encoding="utf-8")
        self.commit("x\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run(["git-meta", "--range", "HEAD"]), 2)

    def test_hook_commit_msg_aviso_e_bloqueio(self):
        self.policy()
        self.commit("inicial\n")
        hook = self.dir / ".git" / "hooks" / "commit-msg"
        with open(hook, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f'#!/bin/sh\nexec sh "{(ROOT / "hooks" / "commit-msg").as_posix()}" "$1"\n')
        hook.chmod(0o755)
        (self.dir / "a.txt").write_text("a", encoding="utf-8")
        self.git("add", "a.txt")
        msg = f"feat: com coautor\n\nCo-authored-by: Bot <{BOT}>\n"
        r = self.git("commit", "-q", "-m", msg, check=False)
        self.assertEqual(r.returncode, 0)
        self.assertIn("warning mode", r.stderr.decode("utf-8", "replace"))
        (self.dir / "b.txt").write_text("b", encoding="utf-8")
        self.git("add", "b.txt")
        env = dict(os.environ, GTAUDIT_HOOK_ENFORCE="1")
        r = self.git("commit", "-q", "-m", msg, check=False, env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BLOCKED", r.stderr.decode("utf-8", "replace"))
        r = self.git("commit", "-q", "-m", "feat: limpo", check=False, env=env)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()

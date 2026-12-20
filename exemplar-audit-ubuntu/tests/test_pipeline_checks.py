"""Regression cases for rules.md 1.1.3. Parse examples without executing them."""

import ast
import unittest

if __package__:
    from .test_scripts import pipeline_lines
else:
    from test_scripts import pipeline_lines


class PipelineChecksTest(unittest.TestCase):
    """Distinguish process execution from piping output into another process."""

    def test_direct_commands_and_literal_pipes(self) -> None:
        for example in (
            'import subprocess\nsubprocess.run(argv, capture_output=True, text=True, check=False)',
            'subprocess.run(["echo", "a | b"])',
            'subprocess.run("echo a || echo b", shell=True)',
            """os.system("echo 'a | b'")""",
            r'os.system("echo a\\|b")',
            'subprocess.Popen(["one"], stdout=subprocess.PIPE)',
        ):
            with self.subTest(example=example):
                self.assertEqual(pipeline_lines(ast.parse(example)), [])

    def test_shell_pipelines(self) -> None:
        for example in (
            'import subprocess as sp\nsp.run("one|two", shell=True)',
            'from os import system as execute\nexecute("one | two")',
            'from subprocess import check_output\ncheck_output(["/bin/sh", "-c", "one | two"])',
            'subprocess.getoutput("one | two")',
        ):
            with self.subTest(example=example):
                self.assertEqual(pipeline_lines(ast.parse(example)), [example.count("\n") + 1])

    def test_connected_processes(self) -> None:
        for example in (
            'subprocess.Popen(["two"], stdin=first.stdout)',
            'subprocess.run(["two"], input=first.stdout)',
        ):
            with self.subTest(example=example):
                self.assertEqual(pipeline_lines(ast.parse(example)), [1])

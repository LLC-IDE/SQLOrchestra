"""
tests/test_sqlo_v4.py — регресс-тесты сборки SQLO v4 (п.3,5,6,7,16 ТЗ).

Без сети: проверяются импортность слоёв, логика лаунчеров, CLI-флаги,
сборка cmdline GUI и фазы auto-цикла на mock-разведке.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class TestBrand(unittest.TestCase):
    def test_logo_and_frames(self):
        from sqlo import brand
        self.assertIn("SQLOrchestra", brand.TAGLINE)
        frames = brand.syringe_frames()
        self.assertGreaterEqual(len(frames), 4)
        for f in frames:
            self.assertIsInstance(f, str)

    def test_print_logo_no_crash(self):
        from sqlo.brand import print_logo, print_banner
        print_logo(); print_banner("4.0.0-test")


class TestWindowLauncher(unittest.TestCase):
    def test_self_cmd_dev(self):
        from sqlo.tools.window import _self_cmd, _project_root
        cmd = _self_cmd(["--version"])
        self.assertTrue(os.path.isdir(_project_root()))
        # dev-раскладка -> bin.sqlo_cli либо sqlo в PATH либо оркестратор
        self.assertTrue(any("sqlo" in c or "python" in c for c in cmd))

    def test_wsl_detect(self):
        from sqlo.tools.window import _is_wsl
        self.assertIn(_is_wsl(), (True, False))


class TestCliFlags(unittest.TestCase):
    def test_flags_registered(self):
        import sqli_orchestrator as so
        src = open(os.path.join(ROOT, "sqli_orchestrator.py")).read()
        for flag in ("--auto", "--own", "--dump", "--gui", "--cli",
                     "--new-window", "--check-tools"):
            self.assertIn(f'"{flag}"', src.replace("'", '"'), flag)
        self.assertTrue(hasattr(so, "main_auto_targets"))


class TestAutoKit(unittest.TestCase):
    def test_build_attack_kit_offline(self):
        from sqlo.core.auto import build_attack_kit
        kit = build_attack_kit(dbms="mysql", use_ai=False, use_github=False,
                               log=lambda m: None)
        self.assertTrue(kit["payloads"])
        self.assertIn("sources", kit)

    def test_resolve_target_bad(self):
        from sqlo.recon.ports import resolve_target
        info = resolve_target("127.0.0.1:1", timeout=0.3,
                              log=lambda m: None)
        self.assertEqual(info["http_urls"], [])


class TestGuiCmdline(unittest.TestCase):
    def test_cmdline_import(self):
        # tkinter может отсутствовать в headless — проверяем только импорт
        try:
            import tkinter  # noqa: F401
        except ImportError:
            self.skipTest("no tkinter")
        from sqlo.ui import app
        self.assertTrue(callable(app.run_gui))
        # проверка чистоты модуля: константы путей
        self.assertTrue(app._ORCH.endswith("sqli_orchestrator.py"))


class TestToolsDeps(unittest.TestCase):
    def test_check_all_shape(self):
        from sqlo.tools.deps import check_all, CORE_TOOLS, missing
        res = check_all(CORE_TOOLS)
        self.assertEqual({r["name"] for r in res},
                         {s.name for s in CORE_TOOLS})
        ms = missing(res, core_only=False)
        self.assertTrue(all(hasattr(m, "name") for m in ms))


if __name__ == "__main__":
    unittest.main(verbosity=2)

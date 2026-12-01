import ast
import re
import unittest
from pathlib import Path

from network_bridge.model import Config, NetworkConfig
from network_bridge.session import Session

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "network_bridge"


class QualityTests(unittest.TestCase):
    def test_removed_contracts_are_not_in_production_source(self):
        banned = (
            "class Profile",
            "PreparedOperation",
            "class Confirmation",
            "TransferSpec",
            "ResumeSlot",
            "RiskJournal",
            "profiles.json",
        )
        offenders = []
        for path in PACKAGE.rglob("*.py"):
            text = path.read_text()
            for token in banned:
                if token in text:
                    offenders.append(f"{path.relative_to(ROOT)}:{token}")
        self.assertEqual(offenders, [])

    def test_no_recovery_or_managed_file_modules(self):
        self.assertFalse((PACKAGE / "recovery.py").exists())
        self.assertLessEqual(len((PACKAGE / "files.py").read_text().splitlines()), 60)
        self.assertLessEqual(
            len((PACKAGE / "session.py").read_text().splitlines()), 700
        )

    def test_runtime_dependencies_stay_small_and_locked(self):
        text = (ROOT / "pyproject.toml").read_text()
        match = re.search(r"dependencies = \[(.*?)\]", text, re.S)
        self.assertIsNotNone(match)
        dependencies = set(re.findall(r'"([^"]+)"', match.group(1)))
        self.assertEqual(
            dependencies,
            {
                "textual==8.2.8",
                "sshuttle==2.0.0",
                "proxy.py==2.4.10",
                "ruamel-yaml==0.19.1",
            },
        )

    def test_all_production_python_parses_on_310_grammar(self):
        for path in PACKAGE.rglob("*.py"):
            with self.subTest(path=path):
                ast.parse(path.read_text(), filename=str(path), feature_version=(3, 10))

    def test_single_config_shape(self):
        config = Config(1, NetworkConfig("direct", ()))
        self.assertEqual(config.network.topology, "direct")
        self.assertFalse(hasattr(config, "profiles"))
        self.assertTrue(hasattr(Session, "apply_config"))
        self.assertFalse(hasattr(Session, "prepare"))
        self.assertFalse(hasattr(Session, "start"))


if __name__ == "__main__":
    unittest.main()

"""Intentionally vulnerable sample fixture for ChainShield Phase 6 safe static validation."""
import subprocess
import yaml


DEMO_API_TOKEN = "CHAINSHIELD_DEMO_TOKEN_PLACEHOLDER_12345"


def load_untrusted_config(raw_yaml: str):
    # Intentional insecure pattern for static validation lab detection
    return yaml.load(raw_yaml, Loader=yaml.Loader)


def run_report_cmd(user_arg: str) -> None:
    # Intentional shell=True pattern for static validation lab detection
    subprocess.run(f"echo {user_arg}", shell=True, check=False)

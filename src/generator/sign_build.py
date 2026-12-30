import argparse
from pathlib import Path

from src.core.signing_keys import load_private_key
from src.protection.executable_icon import notify_executable_icon_changed
from src.protection.integrity import create_integrity_manifest


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create an Ed25519-signed integrity manifest for a Windows build."
    )
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()

    manifest_path = create_integrity_manifest(
        args.executable, load_private_key("release")
    )
    notify_executable_icon_changed(args.executable)
    print(f"Signed integrity manifest created: {manifest_path}")


if __name__ == "__main__":
    main()

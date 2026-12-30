from src.core.signing_keys import initialize_signing_keys


def main() -> None:
    license_key_path, release_key_path = initialize_signing_keys()
    print(f"License signing key is DPAPI-protected at: {license_key_path}")
    print(f"Release signing key is DPAPI-protected at: {release_key_path}")
    print("Keep both files private and do not distribute them.")
    print("Their public trust anchors were written to src/core/trust_store.py.")


if __name__ == "__main__":
    main()

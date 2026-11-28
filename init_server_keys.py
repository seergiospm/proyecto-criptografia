from getpass import getpass
from pathlib import Path

from key_manager import (
    generate_rsa_private_key,
    save_rsa_private_key,
    load_rsa_private_key,
    export_rsa_public_key,
)

BASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = BASE_DIR / "instance" / "keys"


def main():
    password = getpass("Contraseña para proteger las claves del servidor: ").encode(
        "utf-8"
    )

    if not password:
        raise ValueError("La contraseña no puede estar vacía")

    KEYS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    KEYS_DIR.chmod(0o700)

    key_names = (
        "server_encryption_private.pem",
        "server_signing_private.pem",
    )

    for name in key_names:
        path = KEYS_DIR / name

        if path.exists():
            private_key = load_rsa_private_key(path, password)
            print(f"Clave existente cargada: {name}")
        else:
            private_key = generate_rsa_private_key()
            save_rsa_private_key(private_key, path, password)
            print(f"Clave creada: {name}")

        # Comprobamos que puede recuperarse correctamente del archivo.
        recovered_key = load_rsa_private_key(path, password)

        original_public = export_rsa_public_key(private_key)
        recovered_public = export_rsa_public_key(recovered_key)

        assert original_public == recovered_public

        print("OK: la clave guardada conserva su identidad")


if __name__ == "__main__":
    main()

from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from key_manager import (
    generate_aes_key,
    load_rsa_private_key,
)
from crypto_protocol import (
    encrypt_aes_key,
    decrypt_aes_key,
    sign_message,
    verify_signature,
)

BASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = BASE_DIR / "instance" / "keys"


def main():
    password = getpass("Contraseña de las claves del servidor: ").encode("utf-8")

    encryption_private = load_rsa_private_key(
        KEYS_DIR / "server_encryption_private.pem",
        password,
    )

    signing_private = load_rsa_private_key(
        KEYS_DIR / "server_signing_private.pem",
        password,
    )

    encryption_public = encryption_private.public_key()
    signing_public = signing_private.public_key()

    # 1. Entrega protegida de una clave AES.
    original_aes_key = generate_aes_key()

    encrypted_key = encrypt_aes_key(
        encryption_public,
        original_aes_key,
    )

    recovered_aes_key = decrypt_aes_key(
        encryption_private,
        encrypted_key,
    )

    assert original_aes_key == recovered_aes_key
    print("OK: clave AES cifrada y recuperada mediante RSA-OAEP")

    # 2. Firma y verificación de un mensaje.
    message = b"qrypto-v1|test|solicitud-123"

    signature = sign_message(
        signing_private,
        message,
    )

    verify_signature(
        signing_public,
        message,
        signature,
    )

    print("OK: firma RSA-PSS verificada")

    # 3. Un mensaje modificado debe rechazarse.
    try:
        verify_signature(
            signing_public,
            b"qrypto-v1|test|solicitud-999",
            signature,
        )
    except InvalidSignature:
        print("OK: modificación del mensaje detectada")
    else:
        raise AssertionError("Se aceptó un mensaje modificado")

    # 4. La clave de firma no puede abrir el cifrado
    # dirigido a la clave de cifrado.
    try:
        decrypt_aes_key(
            signing_private,
            encrypted_key,
        )
    except ValueError:
        print("OK: una clave privada distinta no puede descifrar")
    else:
        raise AssertionError("Se descifró con una clave incorrecta")


if __name__ == "__main__":
    main()

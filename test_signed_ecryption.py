import os
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidTag

from key_manager import (
    generate_aes_key,
    load_rsa_private_key,
)
from crypto_protocol import (
    sign_and_encrypt,
    decrypt_and_verify,
)

BASE_DIR = Path(__file__).resolve().parent


def main():
    password = getpass("Contraseña de las claves del servidor: ").encode("utf-8")

    signing_private = load_rsa_private_key(
        BASE_DIR / "instance" / "keys" / "server_signing_private.pem",
        password,
    )

    signing_public = signing_private.public_key()

    aes_key = generate_aes_key()

    # Prueba aislada: una clave nueva y un único cifrado.
    nonce = os.urandom(12)

    message = b"Solicitud QR pendiente de autorizacion"

    # Contexto público que queremos proteger.
    associated_data = b"qrypto-v1|server_to_client|qr.challenge|test-channel"

    encrypted = sign_and_encrypt(
        signing_private,
        aes_key,
        nonce,
        message,
        associated_data,
    )

    recovered = decrypt_and_verify(
        signing_public,
        aes_key,
        nonce,
        encrypted,
        associated_data,
    )

    assert recovered == message
    print("OK: mensaje descifrado y firma verificada")

    manipulated = bytearray(encrypted)
    manipulated[0] ^= 1

    try:
        decrypt_and_verify(
            signing_public,
            aes_key,
            nonce,
            bytes(manipulated),
            associated_data,
        )
    except InvalidTag:
        print("OK: modificación del paquete detectada")
    else:
        raise AssertionError("Se aceptó un paquete manipulado")


if __name__ == "__main__":
    main()

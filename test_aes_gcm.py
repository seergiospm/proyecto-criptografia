import os

from cryptography.exceptions import InvalidTag

from key_manager import (
    generate_aes_key,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
)


def main():
    # Esta clave solo se utiliza para esta prueba.
    key = generate_aes_key()

    # Solo ciframos un mensaje con esta clave en esta prueba.
    nonce = os.urandom(12)

    message = b"Solicitud de inicio de sesion mediante QR"

    # Contexto público, pero protegido frente a modificaciones.
    associated_data = b"qrypto-v1|test-message"

    encrypted = encrypt_aes_gcm(
        key,
        nonce,
        message,
        associated_data,
    )

    recovered = decrypt_aes_gcm(
        key,
        nonce,
        encrypted,
        associated_data,
    )

    assert recovered == message
    assert len(encrypted) == len(message) + 16

    print("OK: cifrado y descifrado correctos")

    # Cambiamos un bit del mensaje cifrado.
    manipulated = bytearray(encrypted)
    manipulated[0] ^= 1

    try:
        decrypt_aes_gcm(
            key,
            nonce,
            bytes(manipulated),
            associated_data,
        )
    except InvalidTag:
        print("OK: modificación del contenido detectada")
    else:
        raise AssertionError("Se aceptó un contenido manipulado")

    # Conservamos el cifrado, pero cambiamos el contexto.
    try:
        decrypt_aes_gcm(
            key,
            nonce,
            encrypted,
            b"qrypto-v1|different-purpose",
        )
    except InvalidTag:
        print("OK: modificación de los datos asociados detectada")
    else:
        raise AssertionError("Se aceptaron datos asociados incorrectos")


if __name__ == "__main__":
    main()

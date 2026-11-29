import os

from key_manager import generate_rsa_private_key
from hybrid_crypto import (
    encrypt_hybrid_request,
    decrypt_hybrid_request,
)
from crypto_protocol import (
    sign_and_encrypt,
    decrypt_and_verify,
)


def main():
    # Claves temporales, solo para esta prueba.
    encryption_private = generate_rsa_private_key()
    signing_private = generate_rsa_private_key()

    # Aquí se prepara la petición: aquí generamos el nonce.
    request_nonce = os.urandom(12)
    request_aad = b"qrypto-v1|request|test-operation|exchange-001"

    envelope, client_aes_key = encrypt_hybrid_request(
        encryption_private.public_key(),
        b"Peticion de prueba",
        request_nonce,
        request_aad,
    )

    message, server_aes_key = decrypt_hybrid_request(
        encryption_private,
        envelope,
        request_aad,
    )

    assert message == b"Peticion de prueba"
    assert client_aes_key == server_aes_key
    assert "aes_key" not in envelope

    print("OK: peticion hibrida recuperada")

    # Aquí se prepara la respuesta: nonce distinto.
    response_nonce = os.urandom(12)

    while response_nonce == request_nonce:
        response_nonce = os.urandom(12)

    response_aad = b"qrypto-v1|response|test-operation|exchange-001"

    encrypted_response = sign_and_encrypt(
        signing_private,
        server_aes_key,
        response_nonce,
        b"Respuesta de prueba",
        response_aad,
    )

    response = decrypt_and_verify(
        signing_private.public_key(),
        client_aes_key,
        response_nonce,
        encrypted_response,
        response_aad,
    )

    assert response == b"Respuesta de prueba"

    print("OK: respuesta descifrada y firma verificada")


if __name__ == "__main__":
    main()

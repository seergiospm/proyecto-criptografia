from key_manager import generate_nonce

from key_manager import generate_rsa_private_key
from hybrid_crypto import (
    encrypt_hybrid_request,
    decrypt_hybrid_request,
    build_transport_aad,
)
from crypto_protocol import (
    sign_and_encrypt,
    decrypt_and_verify,
)

from secrets import token_hex

from cryptography.exceptions import InvalidTag

from transport_codec import encode_transport, decode_transport


def main():
    # Claves temporales, solo para esta prueba.
    encryption_private = generate_rsa_private_key()
    signing_private = generate_rsa_private_key()

    # Aquí se prepara la petición: aquí generamos el nonce.
    request_nonce = generate_nonce()
    exchange_id = token_hex(16)

    request_aad = build_transport_aad(
        "request",
        "qr.status",
        exchange_id,
    )

    envelope, client_aes_key = encrypt_hybrid_request(
        encryption_private.public_key(),
        b"Peticion de prueba",
        request_nonce,
        request_aad,
    )

    request_json = encode_transport(
        envelope,
        "request",
        "qr.status",
        exchange_id,
    )

    decoded_envelope, decoded_aad, decoded_exchange_id = decode_transport(
        request_json,
        expected_direction="request",
        expected_operation="qr.status",
    )

    assert decoded_envelope == envelope
    assert decoded_aad == request_aad
    assert decoded_exchange_id == exchange_id

    print("OK: peticion convertida a JSON y recuperada")

    message, server_aes_key = decrypt_hybrid_request(
        encryption_private,
        decoded_envelope,
        decoded_aad,
    )

    assert message == b"Peticion de prueba"
    assert client_aes_key == server_aes_key
    assert "aes_key" not in envelope

    print("OK: peticion hibrida recuperada")

    # Aquí se prepara la respuesta: nonce distinto.
    response_nonce = generate_nonce()

    while response_nonce == request_nonce:
        response_nonce = generate_nonce()

    response_aad = build_transport_aad(
        "response",
        "qr.status",
        exchange_id,
    )

    encrypted_response = sign_and_encrypt(
        signing_private,
        server_aes_key,
        response_nonce,
        b"Respuesta de prueba",
        response_aad,
    )

    response_json = encode_transport(
        {
            "nonce": response_nonce,
            "ciphertext": encrypted_response,
        },
        "response",
        "qr.status",
        exchange_id,
    )

    decoded_response, decoded_response_aad, _ = decode_transport(
        response_json,
        expected_direction="response",
        expected_operation="qr.status",
        expected_exchange_id=exchange_id,
    )

    print("OK: respuesta convertida a JSON y recuperada")

    response = decrypt_and_verify(
        signing_private.public_key(),
        client_aes_key,
        decoded_response["nonce"],
        decoded_response["ciphertext"],
        decoded_response_aad,
    )

    assert response == b"Respuesta de prueba"

    print("OK: respuesta descifrada y firma verificada")

    wrong_contexts = (
        # Otra operación.
        build_transport_aad(
            "request",
            "qr.approve",
            exchange_id,
        ),
        # Dirección incorrecta.
        build_transport_aad(
            "response",
            "qr.status",
            exchange_id,
        ),
        # Otro intercambio, distinto de forma garantizada.
        build_transport_aad(
            "request",
            "qr.status",
            ("0" if exchange_id[0] != "0" else "1") + exchange_id[1:],
        ),
    )

    for wrong_aad in wrong_contexts:
        try:
            decrypt_hybrid_request(
                encryption_private,
                envelope,
                wrong_aad,
            )
        except InvalidTag:
            pass
        else:
            raise AssertionError("Se aceptó un contexto incorrecto")

    print("OK: operación, dirección e intercambio protegidos")

    manipulated_envelope = dict(envelope)
    manipulated = bytearray(envelope["ciphertext"])
    manipulated[0] ^= 1
    manipulated_envelope["ciphertext"] = bytes(manipulated)

    try:
        decrypt_hybrid_request(
            encryption_private,
            manipulated_envelope,
            request_aad,
        )
    except InvalidTag:
        print("OK: contenido manipulado rechazado")
    else:
        raise AssertionError("Se aceptó contenido manipulado")

    try:
        decode_transport(
            response_json,
            expected_direction="response",
            expected_operation="qr.approve",
            expected_exchange_id=exchange_id,
        )
    except ValueError:
        print("OK: respuesta para otra operacion rechazada")
    else:
        raise AssertionError("Se aceptó otra operación")


if __name__ == "__main__":
    main()

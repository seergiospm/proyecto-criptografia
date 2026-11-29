from key_manager import (
    generate_aes_key,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
)

from crypto_protocol import (
    encrypt_aes_key,
    decrypt_aes_key,
    MAX_MESSAGE_SIZE,
)


def encrypt_hybrid_request(
    server_public_key,
    message: bytes,
    nonce: bytes,
    associated_data: bytes,
) -> tuple[dict, bytes]:
    """
    Cifra una petición y protege su clave AES mediante RSA-OAEP.

    Devuelve:
      - El sobre que se transportará.
      - La clave AES local para descifrar la futura respuesta.
    """

    if len(message) > MAX_MESSAGE_SIZE:
        raise ValueError("Mensaje demasiado grande")

    if len(associated_data) > MAX_MESSAGE_SIZE:
        raise ValueError("Datos asociados demasiado grandes")

    aes_key = generate_aes_key()

    encrypted_key = encrypt_aes_key(
        server_public_key,
        aes_key,
    )

    ciphertext = encrypt_aes_gcm(
        aes_key,
        nonce,
        message,
        associated_data,
    )

    envelope = {
        "encrypted_key": encrypted_key,
        "nonce": nonce,
        "ciphertext": ciphertext,
    }

    # aes_key NO forma parte del sobre.
    return envelope, aes_key


def decrypt_hybrid_request(
    server_private_key,
    envelope: dict,
    associated_data: bytes,
) -> tuple[bytes, bytes]:
    """
    Abre una petición híbrida.

    Devuelve el mensaje y la clave AES para preparar la respuesta.
    No comprueba autorización ni repetición.
    """

    if set(envelope) != {"encrypted_key", "nonce", "ciphertext"}:
        raise ValueError("Campos del sobre incorrectos")

    encrypted_key = envelope["encrypted_key"]
    nonce = envelope["nonce"]
    ciphertext = envelope["ciphertext"]

    if not all(
        isinstance(value, bytes) for value in (encrypted_key, nonce, ciphertext)
    ):
        raise ValueError("Los campos del sobre deben ser bytes")

    if len(encrypted_key) != server_private_key.key_size // 8:
        raise ValueError("Longitud de clave cifrada incorrecta")

    if len(nonce) != 12:
        raise ValueError("Longitud de nonce incorrecta")

    if not 16 <= len(ciphertext) <= MAX_MESSAGE_SIZE + 16:
        raise ValueError("Longitud de contenido cifrado incorrecta")

    if len(associated_data) > MAX_MESSAGE_SIZE:
        raise ValueError("Datos asociados demasiado grandes")

    aes_key = decrypt_aes_key(
        server_private_key,
        encrypted_key,
    )

    message = decrypt_aes_gcm(
        aes_key,
        nonce,
        ciphertext,
        associated_data,
    )

    return message, aes_key

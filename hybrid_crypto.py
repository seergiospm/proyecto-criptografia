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

# regex
import re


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

    if not isinstance(message, bytes):
        raise ValueError("El mensaje debe ser bytes")

    if not isinstance(associated_data, bytes):
        raise ValueError("Los datos asociados deben ser bytes")

    if not isinstance(nonce, bytes) or len(nonce) != 12:
        raise ValueError("El nonce debe tener 12 bytes")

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
    if not isinstance(envelope, dict):
        raise ValueError("El sobre debe ser un diccionario")

    if not isinstance(associated_data, bytes):
        raise ValueError("Los datos asociados deben ser bytes")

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


def build_transport_aad(
    direction: str,
    operation: str,
    exchange_id: str,
) -> bytes:
    """Construye el contexto público autenticado del intercambio."""

    if direction not in ("request", "response"):
        raise ValueError("Dirección incorrecta")

    if not isinstance(operation, str):
        raise ValueError("La operación debe ser una cadena")

    # Solo letras minúsculas, números, puntos y guiones bajos.
    # No permite introducir el separador "|" dentro de un campo.
    if re.fullmatch(r"[a-z][a-z0-9_.]{0,63}", operation) is None:
        raise ValueError("Formato de operación incorrecto")

    if not isinstance(exchange_id, str):
        raise ValueError("El identificador debe ser una cadena")

    # Identificador público aleatorio de 16 bytes en hexadecimal.
    if re.fullmatch(r"[0-9a-f]{32}", exchange_id) is None:
        raise ValueError("Identificador de intercambio incorrecto")

    context = f"qrypto-transport-v1|" f"{direction}|" f"{operation}|" f"{exchange_id}"

    return context.encode("ascii")

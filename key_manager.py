# importamos AES-GCM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# constante de la longitud de la clave AES
AES_KEY_LENGTH = 256


def generate_aes_key() -> bytes:

    key = AESGCM.generate_key(bit_length=AES_KEY_LENGTH)

    return key


def encrypt_aes_gcm(
    key: bytes, nonce: bytes, plaintext: bytes, associated_data: bytes
) -> bytes:
    """Cifra el contenido y devuelve ciphertext seguido del tag."""

    if len(key) != 32:
        raise ValueError("La clave AES debe tener 32 bytes")

    if len(nonce) != 12:
        raise ValueError("El nonce debe tener 12 bytes")

    cipher = AESGCM(key)

    ciphertext_and_tag = cipher.encrypt(nonce, plaintext, associated_data)

    return ciphertext_and_tag


def decrypt_aes_gcm(
    key: bytes, nonce: bytes, ciphertext_and_tag: bytes, associated_data: bytes
) -> bytes:
    """Verifica la autenticidad y devuelve el contenido descifrado."""

    if len(key) != 32:
        raise ValueError("La clave AES debe tener 32 bytes")

    if len(nonce) != 12:
        raise ValueError("El nonce debe tener 12 bytes")

    cipher = AESGCM(key)

    plaintext = cipher.decrypt(
        nonce,
        ciphertext_and_tag,
        associated_data,
    )

    return plaintext

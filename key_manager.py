#importamos AES-GCM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

#constante de la longitud de la clave AES
AES_KEY_LENGTH = 256


def generate_aes_key() -> bytes:

    key = AESGCM.generate_key(bit_length=AES_KEY_LENGTH)

    return key
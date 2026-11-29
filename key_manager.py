# Hecho a mano
# librerias para generar y guardar claves rsa en el servidor
import os
from pathlib import Path

# serializacion de claves privadas en un archivo .pem
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# importamos AES-GCM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# para gestionar el acceso simultaneo al conjunto de nonces
from threading import Lock

# constante de la longitud de la clave AES
AES_KEY_LENGTH = 256

# longitud del nonce en B
NONCE_LENGTH = 12

# conjunto de nonces utilizados durante la ejecucion del servidor
used_nonces = set()

# bloqueo para garantizar la exclusion mutua
nonce_lock = Lock()


# generador de claves AESGCM
def generate_aes_key() -> bytes:

    key = AESGCM.generate_key(bit_length=AES_KEY_LENGTH)

    return key


# generamos un nonce que no haya sido utilizado anteriormente
def generate_nonce() -> bytes:

    # garantizamos que solo una peticion pueda acceder al conjunto a la vez
    with nonce_lock:

        # generamos 12 bytes aleatorios criptograficamente seguros
        nonce = os.urandom(NONCE_LENGTH)

        # si el nonce ya ha sido utilizado generamos otro
        while nonce in used_nonces:

            nonce = os.urandom(NONCE_LENGTH)

        # registramos el nonce para evitar su reutilizacion
        used_nonces.add(nonce)

        return nonce


# encriptacion y desencriptacion de AESGCM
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

    plaintext = cipher.decrypt(nonce, ciphertext_and_tag, associated_data)

    return plaintext


# generacion y guardado de claves RSA
def generate_rsa_private_key():
    """Genera una clave privada RSA y su parte pública."""

    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )


# serializacion de claves rsa en instance/keys para mantener los datos
# esto puede hacerse sin encriptar la clave privada pero seria menos seguro
def save_rsa_private_key(private_key, path, password: bytes):
    """Guarda la clave privada cifrada con contraseña, sin sobrescribir archivos."""

    if not password:
        raise ValueError("La contraseña no puede estar vacía")
    # Protege PKCS#8 con el esquema elegido por BestAvailableEncryption.
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )

    # O_EXCL impide sobrescribir una clave existente.
    # 0o600 permite leer y escribir únicamente al propietario.
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(descriptor, "wb") as file:
        file.write(pem)


def load_rsa_private_key(path, password: bytes):
    """Carga una clave privada RSA protegida con contraseña."""

    pem = Path(path).read_bytes()

    private_key = serialization.load_pem_private_key(
        pem,
        password=password,
    )

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("El archivo no contiene una clave RSA")

    if private_key.key_size != 3072:
        raise ValueError("Se esperaba una clave RSA de 3072 bits")

    return private_key


def export_rsa_public_key(private_key) -> bytes:
    """Obtiene la clave pública en formato PEM."""

    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

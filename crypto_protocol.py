from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

OAEP_LABEL = b"qrypto-channel-v1"


def encrypt_aes_key(public_key, aes_key: bytes) -> bytes:
    """Cifra una clave AES-256 para el destinatario."""

    if len(aes_key) != 32:
        raise ValueError("La clave AES debe tener 32 bytes")

    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=OAEP_LABEL,
        ),
    )

    return encrypted_key


def decrypt_aes_key(private_key, encrypted_key: bytes) -> bytes:
    """Recupera una clave AES cifrada mediante RSA-OAEP."""

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=OAEP_LABEL,
        ),
    )

    if len(aes_key) != 32:
        raise ValueError("La clave recuperada no tiene 32 bytes")

    return aes_key


def sign_message(private_key, message: bytes) -> bytes:
    """Firma los bytes exactos del mensaje mediante RSA-PSS."""

    signature = private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=32,
        ),
        hashes.SHA256(),
    )

    return signature


def verify_signature(
    public_key,
    message: bytes,
    signature: bytes,
) -> None:
    """Lanza InvalidSignature si la firma no es válida."""

    public_key.verify(
        signature,
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=32,
        ),
        hashes.SHA256(),
    )

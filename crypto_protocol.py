# encriptacion de claves publicas
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

# protocolo de encriptar despues de firmar
from key_manager import encrypt_aes_gcm, decrypt_aes_gcm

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


# protocolo de firmar y despues encriptar
# al definir tamaños de las partes del mensajes evitas ambigüedad
# se busca encriptar las coas y que no haya colision entre unos mensajes y otros

MAX_MESSAGE_SIZE = 64 * 1024
SIGNATURE_CONTEXT = b"qrypto-signed-message-v1"


def build_signature_input(
    message: bytes,
    associated_data: bytes,
) -> bytes:
    """Une contexto, datos asociados y mensaje sin ambigüedad."""

    return (
        SIGNATURE_CONTEXT
        + len(associated_data).to_bytes(4, "big")
        + associated_data
        + len(message).to_bytes(4, "big")
        + message
    )


def sign_and_encrypt(
    signing_private_key,
    aes_key: bytes,
    nonce: bytes,
    message: bytes,
    associated_data: bytes,
) -> bytes:
    """Firma el mensaje y cifra el paquete con AES-GCM."""

    if len(message) > MAX_MESSAGE_SIZE:
        raise ValueError("Mensaje demasiado grande")

    if len(associated_data) > MAX_MESSAGE_SIZE:
        raise ValueError("Datos asociados demasiado grandes")

    signature_input = build_signature_input(
        message,
        associated_data,
    )

    signature = sign_message(
        signing_private_key,
        signature_input,
    )

    package = len(message).to_bytes(4, "big") + message + signature

    return encrypt_aes_gcm(
        aes_key,
        nonce,
        package,
        associated_data,
    )


def decrypt_and_verify(
    signing_public_key,
    aes_key: bytes,
    nonce: bytes,
    encrypted_package: bytes,
    associated_data: bytes,
) -> bytes:
    """Descifra y devuelve el mensaje solo si su firma es válida."""

    if len(associated_data) > MAX_MESSAGE_SIZE:
        raise ValueError("Datos asociados demasiado grandes")

    signature_size = signing_public_key.key_size // 8

    # 4 bytes de longitud + mensaje + firma + tag GCM.
    maximum_size = 4 + MAX_MESSAGE_SIZE + signature_size + 16

    if len(encrypted_package) > maximum_size:
        raise ValueError("Paquete demasiado grande")

    # Si el tag no es válido, esta llamada lanza InvalidTag.
    package = decrypt_aes_gcm(
        aes_key,
        nonce,
        encrypted_package,
        associated_data,
    )

    if len(package) < 4 + signature_size:
        raise ValueError("Paquete incompleto")

    message_size = int.from_bytes(package[:4], "big")

    if message_size > MAX_MESSAGE_SIZE:
        raise ValueError("Mensaje demasiado grande")

    expected_size = 4 + message_size + signature_size

    if len(package) != expected_size:
        raise ValueError("Longitud del paquete incorrecta")

    message = package[4 : 4 + message_size]
    signature = package[4 + message_size :]

    signature_input = build_signature_input(
        message,
        associated_data,
    )

    # Si la firma no es válida, lanza InvalidSignature.
    verify_signature(
        signing_public_key,
        signature_input,
        signature,
    )

    return message


# Otra opcion para generar nonces


# contruye el nonce
def build_channel_nonce(direction: str, sequence: int) -> bytes:
    """Construye un nonce de 12 bytes a partir de dirección y contador."""

    if type(sequence) is not int:
        raise ValueError("El contador debe ser un entero")

    if not 1 <= sequence < 2**64:
        raise ValueError("Contador fuera de rango")

    if direction == "client_to_server":
        prefix = b"CLNT"
    elif direction == "server_to_client":
        prefix = b"SRVR"
    else:
        raise ValueError("Dirección no válida")

    return prefix + sequence.to_bytes(8, "big")


# construye contexto
def build_channel_aad(
    channel_id: str,
    direction: str,
    operation: str,
    sequence: int,
) -> bytes:
    """Codifica el contexto público que AES-GCM debe autenticar."""

    # También valida dirección y contador.
    nonce = build_channel_nonce(direction, sequence)

    fields = (
        "qrypto-channel-v1",
        channel_id,
        operation,
    )

    encoded_fields = []

    for field in fields:
        if not isinstance(field, str):
            raise ValueError("Los campos deben ser cadenas")

        if not 1 <= len(field) <= 128:
            raise ValueError("Longitud de campo incorrecta")

        try:
            encoded = field.encode("ascii")
        except UnicodeEncodeError as error:
            raise ValueError("Los campos deben ser ASCII") from error

        encoded_fields.append(len(encoded).to_bytes(4, "big") + encoded)

    # El nonce incorpora también dirección y secuencia.
    return b"".join(encoded_fields) + nonce

import base64
import binascii
import json
import re

from crypto_protocol import MAX_MESSAGE_SIZE
from hybrid_crypto import build_transport_aad

# Supera el tamaño del mensaje máximo codificado en base64url,
# incluyendo firma, tag, clave RSA y metadatos.
MAX_TRANSPORT_SIZE = 96 * 1024

# El protocolo actual utiliza RSA de 3072 bits.
RSA_BYTES = 3072 // 8


def _encode_base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode_base64url(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Se esperaba una cadena base64url")

    if re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
        raise ValueError("Base64url incorrecto")

    padding = "=" * ((-len(value)) % 4)

    try:
        decoded = base64.b64decode(
            value + padding,
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error) as error:
        raise ValueError("Base64url incorrecto") from error

    # Rechaza representaciones alternativas de los mismos bytes.
    if _encode_base64url(decoded) != value:
        raise ValueError("Base64url no canónico")

    return decoded


def _reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Clave JSON duplicada")

        result[key] = value

    return result


def _validate_envelope(envelope: dict, direction: str):
    """Valida únicamente la estructura binaria del transporte."""

    if not isinstance(envelope, dict):
        raise ValueError("El sobre debe ser un diccionario")

    expected_fields = {"nonce", "ciphertext"}

    if direction == "request":
        expected_fields.add("encrypted_key")

    if set(envelope) != expected_fields:
        raise ValueError("Campos del sobre incorrectos")

    if not all(isinstance(value, bytes) for value in envelope.values()):
        raise ValueError("Los campos del sobre deben ser bytes")

    if len(envelope["nonce"]) != 12:
        raise ValueError("Longitud de nonce incorrecta")

    if direction == "request":
        if len(envelope["encrypted_key"]) != RSA_BYTES:
            raise ValueError("Longitud de clave RSA incorrecta")

        minimum = 16
        maximum = MAX_MESSAGE_SIZE + 16
    else:
        # Longitud del mensaje (4) + firma RSA + tag GCM.
        minimum = 4 + RSA_BYTES + 16
        maximum = MAX_MESSAGE_SIZE + minimum

    if not minimum <= len(envelope["ciphertext"]) <= maximum:
        raise ValueError("Longitud de ciphertext incorrecta")


def encode_transport(
    envelope: dict,
    direction: str,
    operation: str,
    exchange_id: str,
) -> bytes:
    """Convierte un sobre binario en JSON UTF-8."""

    # Reutiliza las validaciones del contexto existente.
    build_transport_aad(direction, operation, exchange_id)
    _validate_envelope(envelope, direction)

    document = {
        "v": 1,
        "direction": direction,
        "operation": operation,
        "exchange_id": exchange_id,
        "envelope": {
            field: _encode_base64url(value) for field, value in envelope.items()
        },
    }

    encoded = json.dumps(
        document,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    if len(encoded) > MAX_TRANSPORT_SIZE:
        raise ValueError("Mensaje de transporte demasiado grande")

    return encoded


def decode_transport(
    raw: bytes,
    expected_direction: str,
    expected_operation: str,
    expected_exchange_id: str | None = None,
) -> tuple[dict, bytes, str]:
    """
    Recupera el sobre binario, el AAD y el identificador.

    Solo valida formato y contexto esperado.
    Todavía no verifica GCM ni la firma.
    """

    if not isinstance(raw, bytes):
        raise ValueError("El JSON debe recibirse como bytes")

    if len(raw) > MAX_TRANSPORT_SIZE:
        raise ValueError("Mensaje de transporte demasiado grande")

    if expected_direction not in ("request", "response"):
        raise ValueError("Dirección esperada incorrecta")

    if expected_direction == "response" and expected_exchange_id is None:
        raise ValueError("Debe indicarse el intercambio esperado")

    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("JSON incorrecto") from error

    expected_fields = {
        "v",
        "direction",
        "operation",
        "exchange_id",
        "envelope",
    }

    if not isinstance(document, dict) or set(document) != expected_fields:
        raise ValueError("Estructura de transporte incorrecta")

    if type(document["v"]) is not int or document["v"] != 1:
        raise ValueError("Versión no admitida")

    if document["direction"] != expected_direction:
        raise ValueError("Dirección inesperada")

    if document["operation"] != expected_operation:
        raise ValueError("Operación inesperada")

    exchange_id = document["exchange_id"]

    aad = build_transport_aad(
        document["direction"],
        document["operation"],
        exchange_id,
    )

    if expected_exchange_id is not None and exchange_id != expected_exchange_id:
        raise ValueError("Intercambio inesperado")

    encoded_envelope = document["envelope"]

    if not isinstance(encoded_envelope, dict):
        raise ValueError("Sobre incorrecto")

    expected_binary_fields = {"nonce", "ciphertext"}

    if expected_direction == "request":
        expected_binary_fields.add("encrypted_key")

    if set(encoded_envelope) != expected_binary_fields:
        raise ValueError("Campos del sobre incorrectos")

    envelope = {
        field: _decode_base64url(value) for field, value in encoded_envelope.items()
    }

    _validate_envelope(envelope, expected_direction)

    return envelope, aad, exchange_id

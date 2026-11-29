#para obtener el momento de creacion y la caducidad
import time

#funciones auxiliares para las solicitudes QR
from qr_utils import (
    generate_token,
    generate_browser_secret,
    hash_token,
    build_aad
)

#funciones para el cifrado y descifrado de las solicitudes
from key_manager import generate_nonce, encrypt_aes_gcm, decrypt_aes_gcm

#para detectar errores de autenticacion de AESGCM
from cryptography.exceptions import InvalidTag, InvalidSignature

#para recuperar las solicitudes de la base de datos
from database import (
    get_qr_request,
    get_user,
    store_qr_approval,
    get_user_by_id,
    store_qr_consumption
)

#para comparar los hashes de forma segura
from hmac import compare_digest

#funciones para firmar y cifrar los justificantes
from crypto_protocol import sign_and_encrypt, decrypt_and_verify

#para representar los datos del justificante
import json

#tiempo de validez de una solicitud en segundos
QR_EXPIRATION = 120

#creamos una nueva solicitud de autenticacion mediante QR
def create_qr_request(aes_key: bytes):

    #generamos el token y el secreto del navegador
    token = generate_token()
    browser_secret = generate_browser_secret()

    #calculamos sus hashes para almacenarlos en la base de datos
    token_hash = hash_token(token)
    browser_secret_hash = hash_token(browser_secret)

    #obtenemos el momento de creacion de la solicitud
    created_at = int(time.time())

    #calculamos el momento de caducidad
    expires_at = created_at + QR_EXPIRATION

    #construimos los datos asociados de la solicitud
    aad = build_aad(
        "request",
        token_hash,
        browser_secret_hash,
        expires_at
    )

    #informacion de la operacion solicitada
    message = b"Solicitud de inicio de sesion mediante QR"

    #generamos un nonce
    nonce = generate_nonce()

    #ciframos y autenticamos la informacion de la solicitud
    ciphertext = encrypt_aes_gcm(
        aes_key,
        nonce,
        message,
        aad
    )

    #devolvemos los datos de la solicitud
    return {
        "token": token,
        "browser_secret": browser_secret,
        "token_hash": token_hash,
        "browser_secret_hash": browser_secret_hash,
        "created_at": created_at,
        "expires_at": expires_at,
        "status": "pending",
        "request_nonce": nonce,
        "request_ciphertext": ciphertext
    }

#comprobamos la integridad y la caducidad de una solicitud
def validate_qr_request(aes_key: bytes, qr_request: dict) -> bool:

    try:

        #reconstruimos los datos asociados de la solicitud
        aad = build_aad(
            "request",
            qr_request["token_hash"],
            qr_request["browser_secret_hash"],
            qr_request["expires_at"]
        )

        #desciframos y autenticamos la solicitud
        message = decrypt_aes_gcm(
            aes_key,
            qr_request["request_nonce"],
            qr_request["request_ciphertext"],
            aad
        )

        #comprobamos que corresponde a una solicitud de inicio de sesion
        if message != b"Solicitud de inicio de sesion mediante QR":
            return False

        #comprobamos si la solicitud ha caducado
        if int(time.time()) >= qr_request["expires_at"]:
            return False

        return True

    except (InvalidTag, ValueError, TypeError, OverflowError, KeyError):
        return False


#recuperamos una solicitud QR y comprobamos que sea valida
def get_valid_qr_request(aes_key: bytes, token: str) -> dict | None:

    #comprobamos el formato del token
    if not isinstance(token, str) or len(token) != 64:
        return None

    if any(c not in "0123456789abcdef" for c in token):
        return None

    #calculamos el hash del token
    token_hash = hash_token(token)

    #recuperamos la solicitud de la base de datos
    qr_request = get_qr_request(token_hash)

    #comprobamos si existe
    if qr_request is None:
        return None

    #comprobamos la validez de la solicitud
    if not validate_qr_request(aes_key, qr_request):
        return None

    return qr_request


#autorizamos una solicitud QR y generamos su justificante
def approve_qr_request(
    aes_key: bytes,
    signing_private_key,
    token: str,
    username: str
) -> bool:

    #recuperamos y validamos la solicitud
    qr_request = get_valid_qr_request(aes_key, token)

    if qr_request is None:
        return False

    #comprobamos que la solicitud siga pendiente
    if qr_request["status"] != "pending":
        return False

    #obtenemos el usuario que autoriza la solicitud
    user = get_user(username)

    if user is None:
        return False

    #construimos el justificante de autorizacion
    receipt = {
        "operation": "qr_login",
        "user_id": user[0],
        "approved_at": int(time.time())
    }

    #convertimos el justificante a bytes
    message = json.dumps(receipt).encode("utf-8")

    #construimos los datos asociados del justificante
    aad = build_aad(
        "receipt",
        qr_request["token_hash"],
        qr_request["browser_secret_hash"],
        qr_request["expires_at"]
    )

    #generamos un nuevo nonce
    nonce = generate_nonce()

    try:

        #firmamos y ciframos el justificante
        ciphertext = sign_and_encrypt(
            signing_private_key,
            aes_key,
            nonce,
            message,
            aad
        )

        #comprobamos que el justificante sea valido
        recovered_message = decrypt_and_verify(
            signing_private_key.public_key(),
            aes_key,
            nonce,
            ciphertext,
            aad
        )

        if recovered_message != message:
            return False

    except (InvalidTag, InvalidSignature, ValueError):
        return False

    #guardamos el justificante y autorizamos la solicitud
    return store_qr_approval(
        qr_request,
        nonce,
        ciphertext
    )

#consumimos una solicitud autorizada e identificamos al usuario
def consume_qr_request(
    aes_key: bytes,
    signing_public_key,
    token: str,
    browser_secret: str
) -> str | None:

    #recuperamos y validamos la solicitud
    qr_request = get_valid_qr_request(aes_key, token)

    if qr_request is None:
        return None

    #comprobamos que la solicitud este autorizada
    if qr_request["status"] != "approved":
        return None

    #comprobamos el formato del secreto
    if not isinstance(browser_secret, str) or len(browser_secret) != 64:
        return None

    if any(c not in "0123456789abcdef" for c in browser_secret):
        return None

    try:

        #comprobamos que el secreto corresponda al navegador original
        browser_secret_hash = hash_token(browser_secret)

        if not compare_digest(
            browser_secret_hash,
            qr_request["browser_secret_hash"]
        ):
            return None

        #reconstruimos los datos asociados del justificante
        aad = build_aad(
            "receipt",
            qr_request["token_hash"],
            qr_request["browser_secret_hash"],
            qr_request["expires_at"]
        )

        #desciframos el justificante y verificamos su firma
        message = decrypt_and_verify(
            signing_public_key,
            aes_key,
            qr_request["receipt_nonce"],
            qr_request["receipt_ciphertext"],
            aad
        )

        #recuperamos los datos del justificante
        receipt = json.loads(message.decode("utf-8"))

        #comprobamos la operacion autorizada
        if receipt["operation"] != "qr_login":
            return None

        #comprobamos el momento de autorizacion
        approved_at = receipt["approved_at"]

        if type(approved_at) is not int:
            return None

        if not qr_request["expires_at"] - QR_EXPIRATION <= approved_at < qr_request["expires_at"]:
            return None

        if approved_at > int(time.time()):
            return None

        #recuperamos el usuario que autorizo la solicitud
        user_id = receipt["user_id"]

        if type(user_id) is not int or user_id <= 0:
            return None

        user = get_user_by_id(user_id)

        if user is None:
            return None

    except (InvalidTag, InvalidSignature, ValueError, TypeError, KeyError, OverflowError):
        return None

    #marcamos la solicitud como consumida
    if not store_qr_consumption(qr_request):
        return None

    #devolvemos el nombre del usuario autenticado
    return user[1]

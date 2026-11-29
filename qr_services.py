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
from database import get_qr_request, get_user, store_qr_approval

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


if __name__ == "__main__":

    from key_manager import generate_aes_key
    from database import init_db, insert_qr_request

    init_db()

    aes_key = generate_aes_key()

    qr_request = create_qr_request(aes_key)

    insert_qr_request(qr_request)

    print("Solicitud valida:",
          get_valid_qr_request(aes_key, qr_request["token"]) is not None)

    print("Token inexistente:",
          get_valid_qr_request(aes_key, generate_token()) is None)

    #modificamos un byte del texto cifrado
    modified_request = qr_request.copy()

    ciphertext = bytearray(modified_request["request_ciphertext"])
    ciphertext[0] ^= 1

    modified_request["request_ciphertext"] = bytes(ciphertext)

    print("Cifrado manipulado rechazado:",
          not validate_qr_request(aes_key, modified_request))

    #modificamos la caducidad para alterar el AAD
    modified_request = qr_request.copy()
    modified_request["expires_at"] += 120

    print("AAD manipulado rechazado:",
          not validate_qr_request(aes_key, modified_request))

    from database import create_user
    from key_manager import generate_rsa_private_key

    #generamos una clave RSA para la prueba
    signing_private_key = generate_rsa_private_key()

    #creamos un usuario de prueba
    username = "qr_test_" + generate_token()[:12]

    create_user(username, "PasswordDePrueba123")

    #generamos y almacenamos una nueva solicitud
    qr_request = create_qr_request(aes_key)

    insert_qr_request(qr_request)

    #autorizamos la solicitud
    print("\nAutorizacion:", approve_qr_request(
        aes_key,
        signing_private_key,
        qr_request["token"],
        username
    ))

    #recuperamos la solicitud autorizada
    approved_request = get_qr_request(qr_request["token_hash"])

    print("Estado:", approved_request["status"])

    #intentamos autorizar otra vez la misma solicitud
    print("Segunda autorizacion:", approve_qr_request(
        aes_key,
        signing_private_key,
        qr_request["token"],
        username
    ))

    #reconstruimos el AAD del justificante
    aad = build_aad(
        "receipt",
        approved_request["token_hash"],
        approved_request["browser_secret_hash"],
        approved_request["expires_at"]
    )

    #desciframos y verificamos el justificante
    message = decrypt_and_verify(
        signing_private_key.public_key(),
        aes_key,
        approved_request["receipt_nonce"],
        approved_request["receipt_ciphertext"],
        aad
    )

    print("Justificante verificado:", message.decode("utf-8"))

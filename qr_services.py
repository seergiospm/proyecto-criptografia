#para obtener el momento de creacion y la caducidad
import time

#funciones auxiliares para las solicitudes QR
from qr_utils import (
    generate_token,
    generate_browser_secret,
    hash_token,
    build_aad
)

#funciones para el cifrado de las solicitudes
from key_manager import generate_nonce, encrypt_aes_gcm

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
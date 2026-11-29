#generar valores aleatorios criptograficamente seguros
import os

#para generar la imagen del codigo QR
import qrcode

#para almacenar la imagen temporalmente en memoria
from io import BytesIO

#para calcular los hashes
from cryptography.hazmat.primitives import hashes

#constante para el token
TOKEN_LENGTH = 32


#generamos el token que identificara la solicitud
def generate_token() -> str:

    #generamos 32 bytes y los  hexadecimal
    token = os.urandom(TOKEN_LENGTH).hex()

    return token


#vincular la solicitud al navegador
def generate_browser_secret() -> str:

    browser_secret = os.urandom(TOKEN_LENGTH).hex()

    return browser_secret


#calculamos el hash del token para la base de datos
def hash_token(token: str) -> bytes:

    #creamos una instancia para SHA256
    digest = hashes.Hash(hashes.SHA256())

    #cadena a bytes y la metemos en la funcion hash
    digest.update(token.encode("utf-8"))

    #obtenemos el hash 
    return digest.finalize()

#construimos los datos asociados que se autenticaran mediante AESGCM
def build_aad(
    purpose: str,
    token_hash: bytes,
    browser_secret_hash: bytes,
    expires_at: int
) -> bytes:

    #unimos el contexto y los datos de la solicitud
    aad = (
        b"qrypto-v1|"
        + purpose.encode("utf-8")
        + b"|"
        + token_hash
        + browser_secret_hash
        + expires_at.to_bytes(8, "big")
    )

    return aad

#generamos la imagen del QR a partir de la URL de autorizacion
def generate_qr_image(approval_url: str) -> bytes:

    #generamos el codigo QR
    qr = qrcode.make(approval_url)

    #creamos un espacio temporal en memoria
    buffer = BytesIO()

    #guardamos la imagen en formato PNG
    qr.save(buffer, format="PNG")

    #devolvemos los bytes de la imagen
    return buffer.getvalue()


if __name__ == "__main__":

    token = generate_token()

    approval_url = "https://127.0.0.1:5000/approve/" + token

    qr_image = generate_qr_image(approval_url)

    #guardamos una imagen unicamente para realizar la prueba
    with open("test_qr.png", "wb") as file:
        file.write(qr_image)

    print("Imagen QR generada correctamente")

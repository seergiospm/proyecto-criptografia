#generar valores aleatorios criptograficamente seguros
import os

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
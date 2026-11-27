#genera valores aleatorios criptograficamente seguros
import os

#para los hashes
from cryptography.hazmat.primitives import hashes
#para derivar el valor de la contraseña
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
#Para gestionar las contraseñas incorrectas durante la verificación 
from cryptography.exceptions import InvalidKey

#constantes de los parametros
SALT_LENGTH = 16
HASH_LENGTH = 32
ITERATIONS = 600000


def hash_password(password)-> tuple:

    #utiliza el os para obtener 16 bytes aleatorios criptograficamente seguros
    salt = os.urandom(SALT_LENGTH)

    #parametros para el mecanismo criptografico
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=HASH_LENGTH,
        salt=salt,
        iterations=ITERATIONS
        )

    #procesamiento de la contraseña y encode
    password_hash = kdf.derive(password.encode("utf-8"))

    return salt, password_hash

def verify_password(password, salt, password_hash, iterations)-> bool:

    #parametros para el mecanismo criptografico
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=HASH_LENGTH,
        salt=salt,
        iterations=iterations
        )

    try:
        #deriva la contraseña actual y la compara de forma segura con la almacenada
        kdf.verify(password.encode("utf-8"), password_hash)
        return True

    except InvalidKey:
        #si la coontraseña es falsa
        return False
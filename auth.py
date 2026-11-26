#importa la hora para los salt
import os   #importa la hora para los salt

#para los hashes
from cryptography.hazmat.primitives import hashes
#para derivar el valor de la contraseña
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
#Para gestionar las contraseñas incorrectas durante la verificación 
from cryptography.exceptions import InvalidKey


def hash_password(password)-> tuple:

    #utiliza el os para obtener 16 bytes aleatorios criptograficamente seguros
    salt = os.urandom(16)

    #parametros para el mecanismo criptografico
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
        )

    #procesamiento de la contraseña y encode
    password_hash = kdf.derive(password.encode("utf-8"))

    return salt, password_hash

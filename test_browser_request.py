# Antes de correr este script, hay que generar un fichero JSON con la petición híbrida desde el navegador.

# const client = await import("/static/crypto_client.js");
#
# const keyResponse = await fetch(
#    "/static/keys/server_encryption_public.pem",
#    {cache: "no-store"}
# );
#
# if (!keyResponse.ok) {
#    throw new Error("No se pudo cargar la pública");
# }
#
# const publicKey = await client.importEncryptionPublicKey(
#    await keyResponse.text()
# );
#
# const pending = await client.createEncryptedRequest(
#    publicKey,
#    "crypto.test",
#    new TextEncoder().encode("Prueba desde el navegador"),
#    crypto.getRandomValues(new Uint8Array(12))
# );
#
# console.log(pending.body);
#

# Para obtener el sobre usar
# const url = URL.createObjectURL(
#    new Blob(
#        [pending.body],
#        {type: "application/json"}
#    )
# );
#
# const link = document.createElement("a");
# link.href = url;
# link.download = "browser_request.json";
# link.click();
#
# setTimeout(() => URL.revokeObjectURL(url), 1000);

import sys
from getpass import getpass
from pathlib import Path

from init_server_keys import KEYS_DIR
from key_manager import load_rsa_private_key
from transport_codec import decode_transport
from hybrid_crypto import decrypt_hybrid_request

from key_manager import generate_nonce
from crypto_protocol import sign_and_encrypt
from hybrid_crypto import build_transport_aad
from transport_codec import encode_transport


def main():
    if len(sys.argv) != 3:
        raise SystemExit(
            "Uso: python test_browser_request.py peticion.json respuesta.json"
        )

    response_path = Path(sys.argv[2])
    request_path = Path(sys.argv[1])

    # Leer como máximo el límite más un byte.
    from transport_codec import MAX_TRANSPORT_SIZE

    with request_path.open("rb") as file:
        raw = file.read(MAX_TRANSPORT_SIZE + 1)

    envelope, aad, exchange_id = decode_transport(
        raw,
        expected_direction="request",
        expected_operation="crypto.test",
    )

    password = getpass("Contraseña de las claves del servidor: ").encode("utf-8")

    private_key = load_rsa_private_key(
        KEYS_DIR / "server_encryption_private.pem",
        password,
    )

    signing_private = load_rsa_private_key(
        KEYS_DIR / "server_signing_private.pem",
        password,
    )

    del password

    message, aes_key = decrypt_hybrid_request(
        private_key,
        envelope,
        aad,
    )

    assert message == b"Prueba desde el navegador"
    assert len(aes_key) == 32

    print("OK: Python ha descifrado la petición del navegador")

    response_nonce = generate_nonce()

    while response_nonce == envelope["nonce"]:
        response_nonce = generate_nonce()

    response_aad = build_transport_aad(
        "response",
        "crypto.test",
        exchange_id,
    )

    encrypted_response = sign_and_encrypt(
        signing_private,
        aes_key,
        response_nonce,
        b"Respuesta verificada del servidor",
        response_aad,
    )

    response_json = encode_transport(
        {
            "nonce": response_nonce,
            "ciphertext": encrypted_response,
        },
        "response",
        "crypto.test",
        exchange_id,
    )

    # No sobrescribe una prueba anterior.
    with response_path.open("xb") as file:
        file.write(response_json)

    print("OK: respuesta firmada y cifrada guardada")


if __name__ == "__main__":
    main()

# añadir a la consola
# const responseClient = await import(
#    "/static/crypto_client.js?v=2"
# );
#
# const signingKeyResponse = await fetch(
#    "/static/keys/server_signing_public.pem",
#    {cache: "no-store"}
# );
#
# if (!signingKeyResponse.ok) {
#    throw new Error("No se pudo cargar la pública de firma");
# }
#
# const signingPublicKey = await responseClient.importSigningPublicKey(
#    await signingKeyResponse.text()
# );
#
# const responseFile = await fetch(
#    "/static/browser_response.json",
#    {cache: "no-store"}
# );
#
# if (!responseFile.ok) {
#    throw new Error("No se pudo cargar la respuesta");
# }
#
# const responseText = await responseFile.text();
#
# const verified = await responseClient.openEncryptedResponse(
#    signingPublicKey,
#    responseText,
#    pending.context
# );
#
# console.log(new TextDecoder().decode(verified));

//todo esto permite cifrar entre cliente y servidor en el navegador.

const encoder = new TextEncoder();

const MAX_MESSAGE_SIZE = 64 * 1024;
const MAX_TRANSPORT_SIZE = 96 * 1024;


function toBase64url(bytes) {
    let binary = "";

    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
}


function buildTransportAad(direction, operation, exchangeId) {
    if (direction !== "request" && direction !== "response") {
        throw new Error("Dirección incorrecta");
    }

    if (
        typeof operation !== "string"
        || operation.length < 1
        || operation.length > 64
        || !/^[a-z]/.test(operation)
        || /[^a-z0-9_.]/.test(operation)
    ) {
        throw new Error("Operación incorrecta");
    }

    if (
        typeof exchangeId !== "string"
        || exchangeId.length !== 32
        || /[^0-9a-f]/.test(exchangeId)
    ) {
        throw new Error("Identificador de intercambio incorrecto");
    }

    return encoder.encode(
        `qrypto-transport-v1|${direction}|${operation}|${exchangeId}`
    );
}


export async function importRsaPublicKey(pem, algorithmName, usages) {
    const match = pem.trim().match(
        /^-----BEGIN PUBLIC KEY-----([\s\S]+)-----END PUBLIC KEY-----$/
    );

    if (!match) {
        throw new Error("Formato de clave pública incorrecto");
    }

    const base64 = match[1].replace(/\s/g, "");

    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) {
        throw new Error("Contenido PEM incorrecto");
    }

    const binary = atob(base64);

    const der = Uint8Array.from(
        binary,
        character => character.charCodeAt(0)
    );

    const publicKey = await crypto.subtle.importKey(
        "spki",
        der,
        {
            name: algorithmName,
            hash: "SHA-256",
        },
        false,
        usages
    );

    if (publicKey.algorithm.modulusLength !== 3072) {
        throw new Error("Se esperaba RSA de 3072 bits");
    }

    return publicKey;
}


export async function createEncryptedRequest(
    serverPublicKey,
    operation,
    message,
    nonce
) {
    if (!(message instanceof Uint8Array)) {
        throw new Error("El mensaje debe ser Uint8Array");
    }

    if (message.length > MAX_MESSAGE_SIZE) {
        throw new Error("Mensaje demasiado grande");
    }

    if (!(nonce instanceof Uint8Array) || nonce.length !== 12) {
        throw new Error("El nonce debe tener 12 bytes");
    }

    // Copia propia para no depender de cambios externos al array.
    const requestNonce = nonce.slice();

    const exchangeBytes = crypto.getRandomValues(
        new Uint8Array(16)
    );

    const exchangeId = Array.from(
        exchangeBytes,
        byte => byte.toString(16).padStart(2, "0")
    ).join("");

    const aad = buildTransportAad(
        "request",
        operation,
        exchangeId
    );

    // AES nueva para este intercambio petición-respuesta.
    const rawAesKey = crypto.getRandomValues(
        new Uint8Array(32)
    );

    let aesKey;
    let encryptedKey;

    try {
        aesKey = await crypto.subtle.importKey(
            "raw",
            rawAesKey,
            { name: "AES-GCM" },
            false,
            ["encrypt", "decrypt"]
        );

        encryptedKey = await crypto.subtle.encrypt(
            {
                name: "RSA-OAEP",
                label: encoder.encode("qrypto-channel-v1"),
            },
            serverPublicKey,
            rawAesKey
        );
    } finally {
        // Reduce la exposición de esta copia; no garantiza
        // borrado perfecto de todas las copias internas.
        rawAesKey.fill(0);
    }

    const ciphertext = await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv: requestNonce,
            additionalData: aad,
            tagLength: 128,
        },
        aesKey,
        message
    );

    const document = {
        v: 1,
        direction: "request",
        operation,
        exchange_id: exchangeId,
        envelope: {
            encrypted_key: toBase64url(
                new Uint8Array(encryptedKey)
            ),
            nonce: toBase64url(requestNonce),
            ciphertext: toBase64url(
                new Uint8Array(ciphertext)
            ),
        },
    };

    const body = JSON.stringify(document);

    if (encoder.encode(body).length > MAX_TRANSPORT_SIZE) {
        throw new Error("Mensaje de transporte demasiado grande");
    }

    return {
        body,

        // Solo para memoria local. NO enviar este objeto.
        context: {
            aesKey,
            operation,
            exchangeId,
            requestNonce,
        },
    };
}

export async function importEncryptionPublicKey(pem) {
    return importRsaPublicKey(pem, "RSA-OAEP", ["encrypt"]);
}


export async function importSigningPublicKey(pem) {
    return importRsaPublicKey(pem, "RSA-PSS", ["verify"]);
}

function fromBase64url(value) {
    if (
        typeof value !== "string"
        || value.length === 0
        || /[^A-Za-z0-9_-]/.test(value)
    ) {
        throw new Error("Base64url incorrecto");
    }

    const padding = "=".repeat((4 - value.length % 4) % 4);

    const binary = atob(
        value.replace(/-/g, "+").replace(/_/g, "/") + padding
    );

    const bytes = Uint8Array.from(
        binary,
        character => character.charCodeAt(0)
    );

    if (toBase64url(bytes) !== value) {
        throw new Error("Base64url no canónico");
    }

    return bytes;
}


function hasExactFields(value, expectedFields) {
    if (
        value === null
        || typeof value !== "object"
        || Array.isArray(value)
    ) {
        return false;
    }

    const fields = Object.keys(value);

    return (
        fields.length === expectedFields.length
        && expectedFields.every(
            field => Object.hasOwn(value, field)
        )
    );
}


function buildSignatureInput(message, aad) {
    // Debe coincidir exactamente con build_signature_input() de Python.
    const prefix = encoder.encode("qrypto-signed-message-v1");

    const result = new Uint8Array(
        prefix.length + 4 + aad.length + 4 + message.length
    );

    const view = new DataView(result.buffer);

    let offset = 0;

    result.set(prefix, offset);
    offset += prefix.length;

    view.setUint32(offset, aad.length, false);
    offset += 4;

    result.set(aad, offset);
    offset += aad.length;

    view.setUint32(offset, message.length, false);
    offset += 4;

    result.set(message, offset);

    return result;
}


export async function openEncryptedResponse(
    signingPublicKey,
    raw,
    context
) {
    if (
        typeof raw !== "string"
        || encoder.encode(raw).length > MAX_TRANSPORT_SIZE
    ) {
        throw new Error("Respuesta demasiado grande o incorrecta");
    }

    const document = JSON.parse(raw);

    if (!hasExactFields(document, [
        "v",
        "direction",
        "operation",
        "exchange_id",
        "envelope",
    ])) {
        throw new Error("Estructura de respuesta incorrecta");
    }

    if (
        document.v !== 1
        || document.direction !== "response"
        || document.operation !== context.operation
        || document.exchange_id !== context.exchangeId
    ) {
        throw new Error("Respuesta para otro contexto");
    }

    if (!hasExactFields(document.envelope, [
        "nonce",
        "ciphertext",
    ])) {
        throw new Error("Sobre de respuesta incorrecto");
    }

    const nonce = fromBase64url(document.envelope.nonce);

    const ciphertext = fromBase64url(
        document.envelope.ciphertext
    );

    if (nonce.length !== 12) {
        throw new Error("Nonce incorrecto");
    }

    if (
        nonce.every(
            (byte, index) => byte === context.requestNonce[index]
        )
    ) {
        throw new Error("La respuesta reutiliza el nonce de petición");
    }

    const signatureSize = signingPublicKey.algorithm.modulusLength / 8;

    const minimumSize = 4 + signatureSize + 16;
    const maximumSize = MAX_MESSAGE_SIZE + minimumSize;

    if (
        ciphertext.length < minimumSize
        || ciphertext.length > maximumSize
    ) {
        throw new Error("Tamaño de respuesta incorrecto");
    }

    const aad = buildTransportAad(
        "response",
        context.operation,
        context.exchangeId
    );

    // Verifica el tag antes de devolver el paquete descifrado.
    const decrypted = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: nonce,
            additionalData: aad,
            tagLength: 128,
        },
        context.aesKey,
        ciphertext
    );

    const packageBytes = new Uint8Array(decrypted);

    if (packageBytes.length < 4 + signatureSize) {
        throw new Error("Paquete incompleto");
    }

    const view = new DataView(decrypted);
    const messageSize = view.getUint32(0, false);

    if (
        messageSize > MAX_MESSAGE_SIZE
        || packageBytes.length !== 4 + messageSize + signatureSize
    ) {
        throw new Error("Longitud del paquete incorrecta");
    }

    const message = packageBytes.slice(4, 4 + messageSize);
    const signature = packageBytes.slice(4 + messageSize);

    const signatureInput = buildSignatureInput(message, aad);

    const valid = await crypto.subtle.verify(
        {
            name: "RSA-PSS",
            saltLength: 32,
        },
        signingPublicKey,
        signature,
        signatureInput
    );

    if (!valid) {
        throw new Error("Firma del servidor incorrecta");
    }

    // No se entrega el mensaje hasta superar ambas verificaciones.
    return message;
}
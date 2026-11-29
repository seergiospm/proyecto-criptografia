# QRypto: autenticación QR local por HTTP

Aplicación Python/Flask: un navegador A autenticado confirma el QR de un
navegador B. La solicitud caduca a los 120 segundos y solo puede consumirse una
vez. Ambos navegadores mantienen sesiones independientes.

## Diseño criptográfico actual

- **PBKDF2-HMAC-SHA256:** contraseñas con salt aleatorio de 16 bytes, resultado
  de 32 bytes y 600 000 iteraciones.
- **AES-256-GCM:** cifrado e integridad de solicitudes, justificantes y datos de
  sesión en SQLite. Nonces de 12 bytes aleatorios, con comprobación de duplicados
  en este proceso; contextos AAD distintos para cada propósito.
- **RSA-PSS:** firma de justificantes relevantes antes de cifrarlos; RSA-3072,
  SHA-256, MGF1-SHA256 y salt PSS de 32 bytes. La firma se verifica al consumir.
  La privada se almacena en PKCS#8 cifrado con contraseña y permisos restrictivos.
- **HTTP exclusivamente local:** sin certificados ni herramientas TLS. El
  transporte no está cifrado ni autentica criptográficamente al servidor.
- **Sesiones en servidor:** cookie `qrypto_session` con un identificador
  aleatorio de 256 bits, `HttpOnly`, `SameSite=Lax`, sin `Domain`.
  La BD guarda su hash SHA-256 y los datos cifrados con AES-GCM. El identificador
  se rota al autenticar y se revoca al cerrar sesión. Caducidad absoluta: 30 minutos.
  No utiliza `Secure` ni el prefijo `__Host-`, que requieren HTTPS.

Las claves AES de solicitudes y sesiones son independientes, solo viven en
memoria y cambian al reiniciar. Por ello el reinicio invalida todas las sesiones
y elimina las solicitudes QR anteriores. Es una decisión explícita del prototipo
local, no almacenamiento duradero de autorizaciones.

El QR solo lleva una URL HTTP local con el token público. El secreto que vincula
B a la solicitud se guarda dentro de la sesión cifrada del servidor, no en el QR
ni en el contenido de la cookie.

### ¿Qué ocurre con RSA-OAEP y el JavaScript anterior?

Para mantener sencillo el prototipo, no hay un canal criptográfico propio entre
navegador y servidor. Las rutas no usan RSA-OAEP ni `static/crypto_client.js`, y se
han retirado las APIs híbridas incompletas `/api/qr/start` y `/api/qr/status`.
Esto simplifica el código, **no protege el tráfico HTTP**.

Los módulos `hybrid_crypto.py`, `transport_codec.py`, las funciones OAEP de
`crypto_protocol.py` y sus pruebas anteriores se conservan como código de la
propuesta previa, fuera del flujo de la aplicación. No se eliminan claves
existentes. La inicialización actual solo necesita la clave RSA de firma.

## Preparación desde un entorno limpio

Requiere Python 3.10 o posterior y `venv`. No necesita certificados ni `mkcert`.
Las versiones Python están fijadas en `requirements.txt`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python init_server_keys.py
```

Utiliza una contraseña robusta para proteger la privada. Se solicitará también al
arrancar; no se debe escribir en el código, logs o repositorio.

Los archivos PEM siguen siendo necesarios para guardar la clave RSA de firma;
no son certificados TLS. No se incluyen claves privadas ni credenciales reales
en la entrega; `instance/` ya está excluido de Git.

## Ejecutar y probar el flujo

```bash
.venv/bin/python main.py
```

Abre **http://127.0.0.1:5000**. El servidor solo escucha en loopback, sin depurador
ni recarga automática. Rechaza direcciones remotas no locales y nombres de host
no permitidos. Usa `python main.py` para ejecutar la inicialización completa.

1. Registra un usuario y abre su sesión en el navegador A.
2. En otro navegador o perfil B, pulsa «Iniciar sesión mediante QR».
3. Lee el QR y abre su URL en A; en la misma máquina también puedes usar un lector
   de imagen local y copiar la URL. No envíes el QR a servicios externos.
4. Confirma la autorización en A.
5. En B pulsa «Actualizar estado» y después «Completar inicio de sesión».
6. Cerrar B no cierra A; reutilizar la solicitud consumida no abre otra sesión.

No hay lector de cámara integrado. Un móvil no puede acceder al loopback del
ordenador: su acceso por red queda fuera de este prototipo.

### Demo con dos pestañas del mismo navegador

```bash
.venv/bin/python main.py --demo
```

Tras introducir la contraseña de la clave RSA, abre automáticamente:

- **A, sesión manual:** `http://127.0.0.1:5000/login`.
- **B, sesión QR:** `http://127.0.0.1:5001/`.

Se necesitan libres ambos puertos. Si el entorno no puede abrir el navegador,
abre esas direcciones manualmente.

1. En B pulsa «Iniciar sesión mediante QR».
2. En A inicia sesión con un usuario registrado; si no tienes uno, regístralo
   desde esa misma pestaña.
3. B continúa pendiente: el login manual no la autentica ni aprueba el QR.
4. Copia la URL pública mostrada bajo el QR de B y pégala en la barra de A.
   El QR también contiene esa dirección, dirigida al puerto de A.
5. Pulsa «Autorizar acceso» en A. En B, pulsa «Actualizar estado» y
   «Completar inicio de sesión».
6. Cerrar la sesión de una pestaña no cierra la otra. Ctrl+C detiene la demo.

**Los puertos por sí solos no separan las cookies.** El modo demo utiliza nombres
de cookie distintos para cada puerto y comparte únicamente usuarios y solicitudes
en SQLite. Es una simulación funcional, no un aislamiento de seguridad frente a
un navegador comprometido. Fuera de `--demo`, las pestañas normales siguen
compartiendo sesión como en cualquier web.

## Pruebas reproducibles

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Usan SQLite en memoria y claves temporales: no acceden a usuarios ni privadas
reales. Cubren autenticación, flujo QR, consumo repetido, CSRF, HTTP local,
cookies, rotación/revocación/caducidad, datos de sesión manipulados y errores de
AES-GCM/RSA-PSS.

## Límites de seguridad

**Solo para una demostración local en un equipo de confianza, con credenciales
de prueba.** HTTP transmite las contraseñas y el identificador de sesión sin
cifrado. Un atacante capaz de observar o modificar ese tráfico puede robar
credenciales, reutilizar cookies o suplantar respuestas. Loopback limita la
exposición a la red, pero no garantiza seguridad frente a malware local.

AES-GCM y RSA-PSS protegen y verifican los datos almacenados y los justificantes;
no protegen el transporte HTTP. `HttpOnly` y `SameSite` tampoco cifran cookies.
No debe exponerse este servidor a Internet ni a una red compartida.

La revocación y caducidad limitan la reutilización de cookies, no la eliminan
mientras sigan vigentes. La confirmación evita aprobaciones automáticas, pero un
usuario engañado puede aprobar el QR de un atacante. No se afirma resistencia
completa al phishing.

No hay limitación de intentos ni despliegue de producción. Las claves en memoria,
la limpieza de solicitudes al iniciar y el registro de nonces están diseñados
para **un único proceso local**, no varios trabajadores.

# QRypto

Aplicación web local para demostrar el inicio de sesión mediante autorización
QR. Un navegador ya autenticado autoriza una solicitud creada por otro
navegador; el segundo navegador completa el inicio de sesión manualmente.

> **Aviso:** es un prototipo educativo para uso local, no una aplicación lista
> para producción. Utiliza HTTP sin cifrar y solo escucha en la máquina local.

## Funcionalidades

- Registro e inicio de sesión con nombre de usuario y contraseña.
- Inicio de sesión mediante QR con autorización explícita desde una sesión ya
  autenticada.
- Solicitudes QR de un solo uso, válidas durante 120 segundos.
- Sesiones almacenadas en SQLite, con datos cifrados, caducidad de 30 minutos,
  rotación al autenticar y revocación al cerrar sesión.
- Modo demo que permite representar los dos navegadores en pestañas separadas
  del mismo navegador.
- Interfaz web con estilos responsive.

No incluye lector de cámara, recuperación de contraseñas, historial de
solicitudes ni actualización automática del estado QR. En el navegador que
solicita el QR hay que pulsar **Actualizar estado** y, cuando se autorice,
**Completar inicio de sesión**.

## Requisitos

- Python 3.10 o posterior.
- `venv` y acceso a Internet para instalar las dependencias la primera vez.
- Puertos locales 5000; el modo demo también necesita el 5001.

Las dependencias y versiones están indicadas en `requirements.txt`.

## Instalación

Desde la raíz del proyecto:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python init_server_keys.py
```

El último comando solicita una contraseña para proteger la clave privada RSA.
La clave se crea en `instance/keys/`; las claves públicas se guardan en
`static/keys/`. Guarda la contraseña: el programa la vuelve a solicitar al
arrancar. No la escribas en el código ni la compartas.

## Ejecución

```bash
.venv/bin/python main.py
```

Introduce la contraseña de la clave RSA cuando se solicite y abre
<http://127.0.0.1:5000>.

### Flujo de autenticación QR

1. Registra un usuario y accede con él en el navegador A.
2. Abre la aplicación en otro navegador o perfil, B, y selecciona **Iniciar
   sesión mediante QR**.
3. Escanea el QR con un lector local y abre su dirección en A. No envíes el QR
   a servicios externos.
4. Comprueba la solicitud y pulsa **Autorizar acceso** en A.
5. En B pulsa **Actualizar estado** y luego **Completar inicio de sesión**.

La autorización no inicia automáticamente la sesión de B. Si no tienes lector
de QR, puedes abrir la imagen en un lector local. Un móvil no puede acceder al
`127.0.0.1` del ordenador; el acceso desde otros dispositivos no está
implementado.

### Modo demo

```bash
.venv/bin/python main.py --demo
```

Se abren dos pestañas locales:

- **A (manual):** <http://127.0.0.1:5000/login>
- **B (QR):** <http://127.0.0.1:5001/>

Registra o inicia sesión en A; en B crea una solicitud QR. Copia en A la URL
mostrada debajo del QR de B, autorízala y completa el inicio de sesión en B.
Pulsa `Ctrl+C` para detener ambos servidores.

El modo demo usa nombres de cookie distintos para las dos pestañas y comparte
la base de datos. Es una ayuda para la demostración, no una separación de
seguridad entre navegadores.

## Diseño de seguridad y criptografía

- **Contraseñas:** PBKDF2-HMAC-SHA256, salt aleatorio de 16 bytes, clave
  derivada de 32 bytes y 600 000 iteraciones. La contraseña original no se
  almacena.
- **Cifrado autenticado:** AES-256-GCM protege los datos de solicitudes QR,
  justificantes y sesiones guardados en SQLite. Cada cifrado usa un nonce
  aleatorio de 12 bytes; el programa registra nonces durante la ejecución para
  detectar repeticiones. Se usa AAD para vincular cada dato con su propósito y
  contexto.
- **Justificantes de autorización:** RSA-PSS con una clave RSA de 3072 bits y
  SHA-256. El justificante se firma y cifra; al consumir el QR se comprueba el
  cifrado, la firma, la vigencia y que la solicitud corresponda al navegador
  que la inició.
- **Clave privada:** se guarda cifrada en formato PKCS#8, protegida por la
  contraseña introducida al inicializarla. El directorio y el fichero se crean
  con permisos restrictivos en sistemas compatibles.
- **Sesiones:** la cookie contiene un identificador aleatorio, no los datos de
  sesión. La base de datos conserva su hash y los datos cifrados con una clave
  AES independiente. La cookie es `HttpOnly` y `SameSite=Lax`; el identificador
  se rota al autenticar y la sesión se revoca al cerrar sesión.
- **Protecciones web:** tokens CSRF en formularios, límites al tamaño de las
  peticiones, cabeceras de seguridad y rechazo de conexiones que no proceden
  de loopback.

Las claves AES para solicitudes QR y sesiones se generan en memoria al arrancar
y son independientes. Por ello, reiniciar invalida las sesiones anteriores; el
programa también limpia las solicitudes QR al arrancar. Las solicitudes
autorizadas solo se pueden consumir una vez.

### Límites importantes

El servidor usa **HTTP**, no HTTPS. Por tanto, las contraseñas y cookies no
están cifradas durante el transporte. AES-GCM protege ciertos datos almacenados
y RSA-PSS verifica justificantes, pero ninguno de los dos protege la conexión
entre el navegador y el servidor. No expongas la aplicación a Internet ni a
una red compartida, y utiliza únicamente credenciales de prueba.

No hay limitación de intentos de inicio de sesión ni protección completa contra
phishing o malware local. La aplicación está pensada para un único proceso
local: la gestión de claves en memoria y del conjunto de nonces no está diseñada
para múltiples trabajadores.

## Base de datos y archivos generados

La base de datos SQLite se llama `qrypto.db` y se crea en el directorio de
trabajo al inicializar la aplicación. Contiene cuentas, solicitudes QR y
sesiones. Las contraseñas se almacenan como hashes; las solicitudes y los datos
de sesión están cifrados.

`instance/keys/` contiene la clave privada del servidor y debe mantenerse
privado. `static/keys/` contiene la clave pública. No publiques claves privadas,
bases de datos reales ni credenciales.

## Pruebas

Ejecuta la suite automatizada con:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Las pruebas usan bases de datos en memoria y claves temporales. Cubren
autenticación, el flujo QR, CSRF, sesiones, caducidad, consumo repetido y
validaciones criptográficas.

## Estructura principal

| Archivo | Responsabilidad |
| --- | --- |
| `main.py` | Aplicación Flask, rutas y configuración web |
| `database.py` | Persistencia SQLite de usuarios, solicitudes y sesiones |
| `auth.py` | Derivación y verificación de contraseñas |
| `key_manager.py` | Claves, nonces y operaciones AES-GCM/RSA |
| `crypto_protocol.py` | Firma y verificación RSA-PSS de justificantes |
| `qr_services.py` | Creación, autorización y consumo de solicitudes QR |
| `qr_utils.py` | Tokens, datos asociados y generación de imágenes QR |
| `server_sessions.py` | Sesiones de servidor cifradas y revocables |
| `init_server_keys.py` | Creación o comprobación de las claves RSA |
| `demo.py` | Ejecución local en dos puertos para la demostración |
| `templates/`, `static/` | Plantillas HTML, estilos y claves públicas |

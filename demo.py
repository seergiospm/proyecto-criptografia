# Se ha usado IA para ayudar a escribir este código.
"""Dos pestañas locales con cookies distintas, sin duplicar la aplicación."""

import threading
import webbrowser

from werkzeug.serving import make_server


def run_demo(app):
    manual_port = 5000
    qr_port = 5001
    app.config["DEMO_MODE"] = True
    app.config["DEMO_MANUAL_PORT"] = manual_port

    urls = (
        f"http://127.0.0.1:{manual_port}/login",
        f"http://127.0.0.1:{qr_port}/",
    )
    servers = []
    workers = []

    try:
        # Ambos puertos se reservan antes de abrir el navegador.
        for port in (manual_port, qr_port):
            servers.append(make_server("127.0.0.1", port, app, threaded=True))

        for server in servers:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            workers.append(worker)

        print("Demo: pestaña manual:", urls[0])
        print("Demo: pestaña QR:", urls[1])
        print("Las sesiones son independientes. Pulsa Ctrl+C para terminar.")

        def open_tabs():
            for url in urls:
                try:
                    if not webbrowser.open_new_tab(url):
                        print("Abre esta dirección manualmente:", url)
                except (webbrowser.Error, OSError):
                    print("Abre esta dirección manualmente:", url)

        threading.Thread(target=open_tabs, daemon=True).start()
        for worker in workers:
            worker.join()
    except KeyboardInterrupt:
        pass
    finally:
        for server, worker in zip(servers, workers):
            if worker.is_alive():
                server.shutdown()
        for server in servers:
            server.server_close()

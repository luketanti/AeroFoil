"""Lightweight Docker readiness probe. Keep this independent of Flask imports."""
import http.client
import json
import os


def server_address():
    """Use the same bind address and port for the server and its probe."""
    host = (os.getenv('AEROFOIL_HOST') or os.getenv('OWNFOIL_HOST') or '').strip() or '0.0.0.0'
    for key in ('AEROFOIL_PORT', 'OWNFOIL_PORT'):
        try:
            port = int(os.getenv(key, ''))
        except ValueError:
            continue
        return host, max(1, min(port, 65535))
    return host, 8465


def check_ready():
    host, port = server_address()
    host = {'0.0.0.0': '127.0.0.1', '::': '::1'}.get(host, host)
    connection = http.client.HTTPConnection(host, port, timeout=3)
    try:
        connection.request('GET', '/readyz')
        response = connection.getresponse()
        return response.status == 200 and json.loads(response.read(1024)) == {'status': 'ready'}
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        connection.close()


if __name__ == '__main__':
    raise SystemExit(0 if check_ready() else 1)

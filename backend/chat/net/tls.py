import ssl
from pathlib import Path


def create_server_context(
    cert_file: Path | None,
    key_file: Path | None,
) -> ssl.SSLContext:
    if cert_file is None or key_file is None:
        raise RuntimeError("TLS_CERT_FILE and TLS_KEY_FILE must be configured.")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    return context


def create_client_context(ca_file: Path | None = None) -> ssl.SSLContext:
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(ca_file) if ca_file is not None else None,
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context

"""Launcher for the Secure Communication Suite.

    python app.py server [--host 127.0.0.1] [--port 5000]
        Start the chat server (asks for the server key password, or reads
        SECURE_CHAT_SERVER_PASSWORD).

    python app.py ui [--port 8001] [--server-host 127.0.0.1] [--server-port 5000] [--no-browser]
        Start one user's web UI on http://127.0.0.1:<port>/ and open it in the browser.
        Run one per user (e.g. --port 8001 for Alice, --port 8002 for Bob).

    python app.py client [--port 5000]
        The plain command-line client.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(prog="app.py", description="Secure chat launcher")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("server", help="run the chat server", add_help=False)
    sub.add_parser("client", help="run the command-line client", add_help=False)
    ui = sub.add_parser("ui", help="run the web UI for one user")
    ui.add_argument("--port", type=int, default=8001, help="UI port on 127.0.0.1")
    ui.add_argument("--server-host", default="127.0.0.1")
    ui.add_argument("--server-port", type=int, default=5000)
    ui.add_argument("--no-browser", action="store_true", help="don't open a browser tab")

    args, rest = parser.parse_known_args(argv)
    if args.command == "server":
        from net import server
        sys.argv = ["net.server", *rest]
        server.main()
    elif args.command == "client":
        from net import client
        sys.argv = ["net.client", *rest]
        client.main()
    else:
        if rest:
            parser.error(f"unrecognized arguments: {' '.join(rest)}")
        from ui.bridge import run
        run(port=args.port, server_host=args.server_host, server_port=args.server_port,
            open_browser=not args.no_browser)


if __name__ == "__main__":
    main()

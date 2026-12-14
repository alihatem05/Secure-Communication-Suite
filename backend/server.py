import argparse

import uvicorn

from backend.common import create_app

app = create_app("Server")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the chat server and its web UI.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()

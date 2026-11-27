"""Start the SDMS web application.

    python run.py                 # http://127.0.0.1:5000
    python run.py --port 8080
    python run.py --tls           # HTTPS with an ad-hoc self-signed certificate
"""
import argparse
import os

from sdms import create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="Secure Document Management System")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--tls", action="store_true", help="serve over HTTPS with an ad-hoc certificate")
    args = parser.parse_args()
    if args.tls:
        os.environ["SDMS_SECURE_COOKIES"] = "1"
    app = create_app()
    print(f" * SDMS data dir: {app.config['DATA_DIR']}")
    print(f" * SDMS key dir:  {app.config['KEY_DIR']}  (keep this separate from the data dir)")
    # threaded=True, single process: the session store lives in this process's memory.
    app.run(host=args.host, port=args.port, debug=False, threaded=True,
            ssl_context="adhoc" if args.tls else None)


if __name__ == "__main__":
    main()

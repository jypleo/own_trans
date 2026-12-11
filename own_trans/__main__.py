import logging

import uvicorn

from .app import create_app
from .errors import ConfigError


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        app = create_app()
    except ConfigError as error:
        logging.getLogger("own_trans").error("startup_failed code=%s", error)
        raise SystemExit(1) from None
    uvicorn.run(
        app, host="0.0.0.0", port=8000, workers=1, access_log=False, proxy_headers=False, server_header=False
    )


if __name__ == "__main__":
    main()

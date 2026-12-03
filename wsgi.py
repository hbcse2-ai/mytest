"""Production entry point, e.g.:  waitress-serve --listen=127.0.0.1:8000 wsgi:app"""
from nsmk import create_app

app = create_app()

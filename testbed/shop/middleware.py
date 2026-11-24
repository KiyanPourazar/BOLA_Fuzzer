"""Opt-in request logger used to count how many HTTP requests a scanner sends.

Enable with:  BOLA_REQUEST_LOG=1 python manage.py runserver
One JSON line per /api/ request is appended to testbed/request_log.jsonl.
Delete the file before each scan to start counting from zero.
"""
import json
import os
import time

from django.conf import settings

_SKIP = ("/api/schema", "/api/docs")


class RequestLogMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.enabled = os.environ.get("BOLA_REQUEST_LOG") == "1"
        self.path = settings.BASE_DIR / "request_log.jsonl"

    def __call__(self, request):
        response = self.get_response(request)
        if self.enabled and request.path.startswith("/api/") and not request.path.startswith(_SKIP):
            auth = request.META.get("HTTP_AUTHORIZATION", "")
            rec = {
                "t": round(time.time(), 3),
                "method": request.method,
                "path": request.path,
                "status": response.status_code,
                "auth_tail": auth[-6:] if auth else "",
            }
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        return response

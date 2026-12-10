"""Small middleware: the health check and the Content-Security-Policy header.

The policy only allows scripts, styles, images and form targets from this
site itself. Even if an attacker managed to get markup into a page, the
browser would refuse to run an injected inline script or load one from
another origin (defence in depth for mis-user story MS-3).
"""

POLICY = "; ".join(
    [
        "default-src 'self'",
        "img-src 'self' data:",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)


class ContentSecurityPolicyMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.headers.setdefault("Content-Security-Policy", POLICY)
        return response


class HealthCheckMiddleware:
    """Answers /healthz before any other middleware runs.

    Hosting platforms and Docker probe this path, sometimes with a Host header
    that is not in ALLOWED_HOSTS or over plain HTTP. Answering here keeps the
    probe working without loosening those settings for real requests. The
    response says only whether the app and its database are up.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == "/healthz":
            from .views import healthz

            return healthz(request)
        return self.get_response(request)

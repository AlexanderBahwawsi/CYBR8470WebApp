"""Adds a Content-Security-Policy header to every response.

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

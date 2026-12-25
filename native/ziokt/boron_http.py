"""Carbon Liquidity is served exclusively by the ZCR backend."""
from .boron_zcr_http import BASE, dispatch as zcr_dispatch

STATUS = BASE + "/status"
CATALOG = BASE + "/operations"
SUBMIT = BASE + "/transactions"


def dispatch(request, gateway, parts):
    if not parts.path.startswith(BASE + "/"):
        return False
    if gateway.boron_zcr is None:
        if request.command == "POST":
            request.close_connection = True
        request.send(503, {"error": "ZCR_LIQUIDITY_NOT_CONFIGURED"})
        return True
    return zcr_dispatch(request, gateway, parts)

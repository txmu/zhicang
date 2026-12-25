"""Owner-authenticated GUI adapter to the same typed, audited MCP dispatcher."""
from collections import deque
import hmac
import time
from .gateway import read_token
from .protocol import secure_read, strict_json


class GuiError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def dispatch(gateway, authorization, payload=None):
    if not isinstance(authorization, str) or not hmac.compare_digest(authorization, 'Bearer '+read_token(gateway.config['admin_token'])):
        raise GuiError(401, 'Node administrator authentication required; public content uses the independent application API')
    path = gateway.config.get('mcp_config')
    if not path:
        raise GuiError(503, 'GUI tool adapter is not configured')
    with gateway.lock:
        now = time.monotonic()
        calls = getattr(gateway, '_gui_calls', None)
        if calls is None:
            calls = deque()
            gateway._gui_calls = calls
        while calls and now - calls[0] >= 60:
            calls.popleft()
        if len(calls) >= 1200:
            raise GuiError(429, 'GUI request rate exceeded')
        calls.append(now)
        if getattr(gateway, '_gui_service', None) is None:
            from .mcp import Service
            config = strict_json(secure_read(path));config['config_path'] = str(path)
            gateway._gui_service = Service(config, gateway=gateway)
        service = gateway._gui_service

    client = service.client('ziokt-operator')
    if not client:
        raise GuiError(403, 'Owner MCP client unavailable')
    principal = {'client':'ziokt-operator','scopes':set(client['scopes']), 'expires':2**63, 'token_id':'gateway-gui-owner'}

    def allowed(tool):
        if getattr(gateway,'boron_zcr',None) is None:return True
        # Legacy native tools may read/write old property state; use explicit ZCR routes instead.
        name=tool.get('name','')
        scope=tool.get('scope',''); route=service.dispatch.get(name,())
        return not (scope.startswith('corium:') or name.startswith('corium_') or (route and route[0] in {'workflow-apply','native','plan','corium-protocol','registry'}))
    if payload is None:
        tools = [{k:v for k,v in tool.items() if k!='scope'} for tool in service.tools.values() if service.permitted(principal, tool) and allowed(tool)]
        return {'tools':tools, 'count':len(tools)}
    if not isinstance(payload, dict) or set(payload)-{'name','arguments','idempotency_key','confirm'} or not {'name','arguments'}<=set(payload):
        raise GuiError(400, 'Typed tool name and arguments required')
    if not isinstance(payload['name'], str) or not isinstance(payload['arguments'], dict):
        raise GuiError(400, 'String tool name and object arguments required')
    tool = service.tools.get(payload['name'])
    if not tool or not allowed(tool):
        raise GuiError(404, 'Tool unavailable')
    if tool['annotations']['destructiveHint'] and payload.get('confirm') is not True:
        raise GuiError(409, 'Explicit write confirmation required')
    return service.call(principal, payload['name'], payload['arguments'], payload.get('idempotency_key'))

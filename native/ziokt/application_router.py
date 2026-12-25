"""One owner-configured, typed native application entry for every component."""
import threading
from pathlib import Path

from .application_data import METHODS as APPLICATION_READ
from .component_links import COMPONENTS
from .protocol import ProtocolError, identifier, secure_read, strict_json

BACKENDS = COMPONENTS | {"liquid", "cont", "tc16-chain", "tc16-etp-compiler", "lapp"} | APPLICATION_READ.keys()


class ApplicationRouter:
    def __init__(self, path):
        self._backends={};self._backend_lock=threading.RLock()
        self.path=Path(path);self.raw=secure_read(path);self.config=strict_json(self.raw)
        if (not isinstance(self.config, dict) or not {"schema", "components"} <= self.config.keys()
                or self.config.keys() - {"schema", "components", "aliases"}
                or self.config["schema"] != "ziokt.application-router.v1"
                or not isinstance(self.config["components"], dict)
                or self.config["components"].keys() - BACKENDS):
            raise ProtocolError('INVALID_ROUTER','fixed component routing table required')
        aliases = self.config.get("aliases", {})
        if (not isinstance(aliases, dict) or len(aliases) > 32 or aliases.keys() & BACKENDS
                or not (aliases or self.config["components"])):
            raise ProtocolError("INVALID_ROUTER", "bounded distinct component aliases required")
        self.routes = {}
        for component, route in self.config["components"].items():
            self.routes[component] = (component, self._validate_route(component, route))
        for target, entry in aliases.items():
            identifier(target, "application route alias")
            if not isinstance(entry, dict) or not isinstance(entry.get("component"), str) or entry["component"] not in BACKENDS:
                raise ProtocolError("INVALID_ROUTER", "alias requires a supported component")
            component = entry["component"]
            route = {key: value for key, value in entry.items() if key != "component"}
            self.routes[target] = (component, self._validate_route(component, route))

    @staticmethod
    def _validate_route(component, route):
        fields = {"config", "methods"}
        if component in {"shadow6", "corium"}:
            fields = {"federation_config", "provider", "methods"}
        elif component == "etp":
            fields |= {"binary", "digest"}
        if (not isinstance(route, dict) or route.keys() != fields or not isinstance(route["methods"], list)
                or not 1 <= len(route["methods"]) <= 32
                or any(not isinstance(method, str) or not 1 <= len(method) <= 64 for method in route["methods"])):
            raise ProtocolError("INVALID_ROUTER", "exact route and method grants required")
        for field in fields - {"provider", "methods", "digest"}:
            value = route[field]
            if not isinstance(value, str) or not Path(value).is_absolute() or ".." in Path(value).parts:
                raise ProtocolError("INVALID_ROUTER", "fixed absolute backend paths required")
        return route

    def call(self,target,method,params):
        try:current=secure_read(self.path)
        except (OSError,ProtocolError):self.close();raise
        if current!=self.raw:
            self.close();raise ProtocolError('STALE_PLAN','application routing configuration changed')
        if not isinstance(target,str) or target not in self.routes or not isinstance(method,str) or not isinstance(params,dict):raise ProtocolError('POLICY_DENIED','configured typed component call required')
        component, route = self.routes[target]
        if method not in route['methods']:raise ProtocolError('POLICY_DENIED','component method is not granted')
        if component == "lapp":
            from .lapp import route as lapp_call
            return lapp_call(route["config"], method, params)
        if component == "tc16-etp-compiler":
            if method != "etp.tc16.compile":
                raise ProtocolError("METHOD_UNSUPPORTED", "typed ETP compiler method required")
            from .tc16_routes import etp_compile
            return etp_compile(route["config"], params)
        if component == "tc16-chain":
            from .tc16_routes import CHAIN_METHODS, chain_call
            if method not in CHAIN_METHODS:
                raise ProtocolError("METHOD_UNSUPPORTED", "typed TC-16 contract method required")
            return chain_call(route["config"], method, params)
        if component in {'liquid','cont'}:
            from .liquid_routes import liquid_call
            return liquid_call(component, route['config'], method, params)
        if component in APPLICATION_READ:
            from .application_data import read
            return read(component, route["config"], method, params)
        if component in {'shadow6','corium'}:
            from .config import load
            from .client import NativeClient
            config=load(route['federation_config'])
            provider=next((p for p in config['providers'] if p['provider_id']==route['provider'] and p['native_project']==component),None)
            if not config['enabled'] or provider is None:raise ProtocolError('POLICY_DENIED','enabled matching native provider required')
            return NativeClient(config['federation_id'],provider).call(method,params)
        if component=='etp':
            from .etp import EtpGateway
            with self._backend_lock:
                backend=self._backends.get(target)
                if backend is None:
                    backend=EtpGateway(route['binary'],route['digest'],route['config']);self._backends[target]=backend
                return backend.call(method,params)
        else:
            from .companion_bridge import CompanionBridge
            backend=CompanionBridge(route['config'])
            if backend.app!=component:
                backend.close();raise ProtocolError('SCOPE_MISMATCH','target does not match configured application identity')
        try:return backend.call(method,params)
        finally:backend.close()

    def close(self):
        with self._backend_lock:
            backends=list(self._backends.values());self._backends.clear()
        for backend in backends:backend.close()

    def __enter__(self):return self
    def __exit__(self,*exc):self.close()


def serve(path,input_stream,output_stream):
    """Owner-started bounded JSONL process; no listener, sockets or implicit daemon."""
    from .protocol import encoded
    router=ApplicationRouter(path)
    try:
        for _ in range(4096):
            frame=input_stream.readline(131073)
            if not frame:break
            terminal=len(frame)>131072 or not frame.endswith(b'\n')
            try:
                if terminal:raise ProtocolError('REQUEST_LIMIT','bounded newline terminated application frame required')
                request=strict_json(frame,131072,string_limit=32768)
                if not isinstance(request,dict) or set(request)!={'target','method','params'}:raise ProtocolError('INVALID_REQUEST','exact target/method/params required')
                result=router.call(request['target'],request['method'],request['params'])
                response={'ok':True,'result':result}
                raw=encoded(response)+b'\n'
                if len(raw)>131072:raise ProtocolError('RESPONSE_LIMIT','bounded application result required')
            except ProtocolError as error:
                raw=encoded({'ok':False,'error':{'code':error.code}})+b'\n'
            except (OSError,ValueError,TypeError):
                raw=encoded({'ok':False,'error':{'code':'APPLICATION_REJECTED'}})+b'\n'
            output_stream.write(raw);output_stream.flush()
            if terminal:break
    finally:router.close()

"""Local, owner-pinned, bounded component circuits with explicit data projections."""
from pathlib import Path

from .application_data import METHODS as APPLICATION_READ
from .application_router import ApplicationRouter
from .etp_pool import METHODS as POOL_METHODS, READ_ONLY as POOL_READS
from .protocol import ProtocolError, encoded, identifier, secure_read, strict_json

SCHEMA = "ziokt.circuit.v1"
COMMON_READ = frozenset({"component.status", "component.health", "object.status", "object.reference",
                         "object.chunk.get", "chat.pull", "vault.get", "tri.get", "package.verify",
                         "sim.reminders.pull", "ano.evaluate", "ano.defence", "ano.calculate", "ano.laws"})
PROVIDER_READ = frozenset({"status.get", "capabilities.get", "objects.list", "events.list", "content.get"})
ETP_READ = POOL_READS | {"etp.stats", "etp.huoban.snapshot", "etp.forum.identity", "etp.forum.scan", "etp.forum.get",
                         "etp.fileshare.list", "etp.fileshare.manifest", "etp.fileshare.chunk"}
LIQUID_READ = frozenset({"status", "kv.read", "kv.scan", "history"})
CONT_READ = frozenset({"status", "read", "resolve", "scan", "tc16.resolve"})
TC16_READ = COMMON_READ | {"tc16.run", "tc16.execute", "tc16.compile"}
TC16_CHAIN_READ = frozenset({"contract.status", "contract.show", "contract.receipt"})
PUBLIC_WRITES = {"liquid": {"kv.commit", "put", "delete"},
                 "cont": {"create", "commit", "put", "delete", "tc16.publish"},
                 "tc16-chain": {"contract.deploy", "contract.call"},
                 "lapp": {"lapp.run", "lapp.settle"}}
MAX_FRAME = 65536


def method_policy(component, method):
    public = method in PUBLIC_WRITES.get(component, ())
    if public:
        return "public-write"
    if component == "etp":
        if method in POOL_METHODS - ETP_READ:
            return "local-write"
        allowed = ETP_READ
    elif component in ("corium", "shadow6"):
        allowed = PROVIDER_READ
    elif component == "liquid":
        allowed = LIQUID_READ
    elif component == "cont":
        allowed = CONT_READ
    elif component == "tc16":
        allowed = TC16_READ
    elif component == "lapp":
        allowed = {"lapp.status", "lapp.receipt", "lapp.audit"}
    elif component == "tc16-chain":
        allowed = TC16_CHAIN_READ
    elif component == "tc16-etp-compiler":
        allowed = {"etp.tc16.compile"}
    elif component in APPLICATION_READ:
        allowed = APPLICATION_READ[component]
    else:
        allowed = COMMON_READ
    if method not in allowed:
        raise ProtocolError("CIRCUIT_METHOD_DENIED", "component method is outside the Circuit data surface")
    return "read"


def _bound(value):
    return strict_json(encoded(value), MAX_FRAME, string_limit=16384)


def _reference(value, inputs, upstream):
    if not isinstance(value, dict):
        raise ValueError("explicit Circuit parameter expression required")
    if set(value) == {"value"}:
        _bound(value["value"])
    elif set(value) == {"input"} and isinstance(value["input"], str) and value["input"] in inputs:
        pass
    elif set(value) == {"step", "path"} and isinstance(value["step"], str) and value["step"] in upstream:
        path = value["path"]
        if (not isinstance(path, list) or len(path) > 8 or any(
                not (isinstance(key, str) and len(key) <= 128 or type(key) is int and 0 <= key <= 127)
                for key in path)):
            raise ValueError("bounded Circuit output path required")
    else:
        raise ValueError("Circuit expressions must reference declared inputs or earlier steps")


def _project(value, inputs, outputs):
    if "value" in value:
        return value["value"]
    if "input" in value:
        return inputs[value["input"]]
    result = outputs[value["step"]]
    for key in value["path"]:
        if (isinstance(result, dict) and isinstance(key, str) and key in result
                or isinstance(result, list) and type(key) is int and key < len(result)):
            result = result[key]
        else:
            raise ProtocolError("CIRCUIT_OUTPUT_MISSING", "an expected value is absent from a component response")
    return result


class Circuit:
    def __init__(self, path):
        self.path = Path(path)
        self.raw = secure_read(path, MAX_FRAME)
        self.plan = strict_json(self.raw, MAX_FRAME)
        plan = self.plan
        if (not isinstance(plan, dict) or set(plan) != {"schema", "router", "inputs", "steps", "outputs", "publish_public"}
                or plan["schema"] != SCHEMA or type(plan["publish_public"]) is not bool):
            raise ValueError("exact Circuit plan required")
        from .config import absolute
        router_path = absolute(plan["router"])
        self.router = ApplicationRouter(router_path)
        self.effects = {}
        self._validate()

    def _validate(self):
        plan = self.plan
        inputs = plan["inputs"]
        if not isinstance(inputs, list) or len(inputs) > 32:
            raise ValueError("bounded Circuit inputs required")
        for name in inputs:
            identifier(name, "input")
        if len(inputs) != len(set(inputs)):
            raise ValueError("duplicate Circuit input")
        steps = plan["steps"]
        if not isinstance(steps, list) or not 1 <= len(steps) <= 12:
            raise ValueError("Circuit requires 1 to 12 steps")
        for step in steps:
            if not isinstance(step, dict) or set(step) != {"id", "target", "method", "params"}:
                raise ValueError("exact Circuit step required")
            step_id, target, method = step["id"], step["target"], step["method"]
            identifier(step_id, "step")
            if step_id in self.effects or not isinstance(target, str) or not isinstance(method, str):
                raise ValueError("distinct Circuit step and fixed target/method required")
            route = self.router.routes.get(target)
            if route is None or method not in route[1]["methods"]:
                raise ProtocolError("POLICY_DENIED", "Circuit method lacks an owner route grant")
            component = route[0]
            effect = method_policy(component, method)
            if effect == "public-write" and not plan["publish_public"]:
                raise ProtocolError("POLICY_DENIED", "Circuit publication requires owner approval in the plan")
            params = step["params"]
            if not isinstance(params, dict) or len(params) > 24:
                raise ValueError("bounded Circuit arguments required")
            for value in params.values():
                _reference(value, inputs, self.effects)
            if component == "etp" and method in POOL_METHODS | {"etp.huoban.snapshot"} and (
                not isinstance(params.get("actor"), dict) or set(params["actor"]) != {"value"}
            ):
                raise ProtocolError("POLICY_DENIED", "PoolMemory Circuit actor must be pinned by the owner")
            if component == "tc16-chain" and method == "contract.call" and (
                not isinstance(params.get("contract_id"), dict) or set(params["contract_id"]) != {"value"}
            ):
                raise ProtocolError("POLICY_DENIED", "contract call target must be pinned in the Circuit")
            self.effects[step_id] = effect
        outputs = plan["outputs"]
        if not isinstance(outputs, dict) or len(outputs) > 24:
            raise ValueError("bounded Circuit outputs required")
        for value in outputs.values():
            _reference(value, inputs, self.effects)

    def describe(self):
        return {"schema": SCHEMA, "inputs": self.plan["inputs"], "outputs": sorted(self.plan["outputs"]),
                "steps": [{"id": s["id"], "target": s["target"], "method": s["method"],
                           "effect": self.effects[s["id"]]} for s in self.plan["steps"]]}

    def run(self, inputs):
        if secure_read(self.path, MAX_FRAME) != self.raw:
            raise ProtocolError("STALE_PLAN", "Circuit configuration changed")
        if not isinstance(inputs, dict) or inputs.keys() != set(self.plan["inputs"]):
            raise ValueError("exact declared Circuit inputs required")
        inputs = _bound(inputs)
        output = {}
        applied = []
        step_id = None
        try:
            for step in self.plan["steps"]:
                step_id = step["id"]
                params = {k: _project(ref, inputs, output) for k, ref in step["params"].items()}
                data = self.router.call(step["target"], step["method"], _bound(params))
                applied.append(step_id)
                output[step_id] = _bound(data)
            step_id = None
            values = _bound({k: _project(ref, inputs, output) for k, ref in self.plan["outputs"].items()})
        except (ProtocolError, OSError, ValueError, TypeError) as error:
            return {"schema": SCHEMA, "healthy": False, "completed": applied, "failed_step": step_id,
                    "error": getattr(error, "code", "CIRCUIT_STEP_REJECTED")}
        return {"schema": SCHEMA, "healthy": True, "completed": applied, "outputs": values}

    def close(self):
        self.router.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

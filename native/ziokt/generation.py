"""Release identity for local inspection and authenticated federation discovery."""
from . import __release_name__, __version__

METHOD = "generation.get"
IDENTITY = {'atomic_number': 9, 'description': 'Fluorine rolling', 'enabled_by_default': True, 'feature': 'pq-experiments', 'id': 'ziokt.fluorine', 'schema': 'ziokt.generation-identity.v1', 'symbol': 'F', 'visibility': 'trusted-network'}


def identity():
    from .carbon_net import capabilities
    return {**IDENTITY, "generation": __release_name__, "version": __version__,
            "bundled_etp_version": "3.0.0",
            "native_adapter": "fluorine-v1", "zsa_profile": "full", "channel":"rolling",
            "bundled_cent_version": "1.2.3",
            "quantum_shield_default": False, "carbon_net": capabilities()}

"""Module PKI (Membre B) : identité, certificats X.509, signature et vérification.

Interface publique pour la couche d'intégration (voir GUIDE_MEMBRE_B) :

    from pki import pki_sign, pki_verify
"""
from .api import (  # noqa: F401
    load_payload,
    payload_path_for,
    pki_sign,
    pki_verify,
    save_payload,
)

__all__ = ["pki_sign", "pki_verify", "save_payload", "load_payload", "payload_path_for"]

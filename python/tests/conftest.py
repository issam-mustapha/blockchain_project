import pytest

from pki.ca import create_root_ca
from pki.identity import create_author_identity


@pytest.fixture(scope="session")
def pki_env(tmp_path_factory):
    """CA + auteur AUTHOR_001 avec les paramètres par défaut (RSA 3072)."""
    data = tmp_path_factory.mktemp("pki_data")
    create_root_ca(data)
    create_author_identity("AUTHOR_001", data)
    return data


@pytest.fixture()
def document(tmp_path):
    f = tmp_path / "oeuvre.txt"
    f.write_bytes(b"Rapport de projet - version 1\n")
    return f

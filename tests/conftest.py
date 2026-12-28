import os

import pytest


@pytest.fixture()
def scope_file(tmp_path):
    p = tmp_path / "scope.json"
    p.write_text(
        '{"target": "lab", "authorization": "mine",'
        ' "allowed_hosts": ["127.0.0.1", "localhost"],'
        ' "allowed_cidrs": ["10.1.2.0/24"]}',
        encoding="utf-8",
    )
    return str(p)
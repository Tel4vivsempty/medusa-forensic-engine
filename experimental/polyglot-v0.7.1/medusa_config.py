import os
import re
import json
from pathlib import Path

def resolve(name, demo=None):

    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        raise ValueError("IDENTIFICADOR INVALIDO")

    mode = os.environ.get("MEDUSA_MODE", "demo")

    if mode == "demo":
        return demo

    if mode != "private":
        raise ValueError("MODO INVALIDO")

    location = os.environ.get(
        "MEDUSA_PRIVATE_CONFIG"
    )

    if not location:
        raise RuntimeError("CONFIGURACION NO DEFINIDA")

    path = Path(location).expanduser()

    if not path.is_file():
        raise RuntimeError("CONFIGURACION NO DISPONIBLE")

    if path.stat().st_mode & 0o077:
        raise PermissionError("PERMISOS INSEGUROS")

    config = json.loads(
        path.read_text(encoding="utf-8")
    )

    if "aliases" in config or "values" in config:

        aliases = config["aliases"]
        values = config["values"]

        if name not in aliases:
            raise KeyError("VARIABLE NO CONFIGURADA")

        token = aliases[name]

        ru = "[ЖБФДЦЯЛШЩЮ]"
        zh = "[玄龙山水月星天火木金]"

        pattern = ru + zh + ru + zh + ru + zh + ru

        if not re.fullmatch(pattern, token):
            raise ValueError("TOKEN MUTE INVALIDO")

        if token not in values:
            raise KeyError("TOKEN NO CONFIGURADO")

        if values[token] is None:
            raise ValueError("VALOR NO CONFIGURADO")

        return values[token]

    if name not in config:
        raise KeyError("VARIABLE NO CONFIGURADA")

    return config[name]

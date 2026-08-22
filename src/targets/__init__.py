from .generic import GenericTarget
from .dvwa import DvwaTarget
from .juiceshop import JuiceShopTarget

_REGISTRY = {"generic": GenericTarget, "dvwa": DvwaTarget, "juiceshop": JuiceShopTarget}


def build_target(config: dict):
    ttype = str(config.get("target", {}).get("type", "")).lower()

    # Backward-compatible auto-detection for old configs without `type`
    if ttype not in _REGISTRY:
        url = str(config.get("target", {}).get("url", "")).lower()
        if "4280" in url or "dvwa" in url:
            ttype = "dvwa"
        elif "3000" in url or "juice" in url:
            ttype = "juiceshop"
        else:
            ttype = "generic"

    return _REGISTRY[ttype](config)
"""Fail closed: only CIRCL is eligible in this release."""
def authorize(config, name):
    p = config["providers"].get(name, {})
    if (name != "circl_hashlookup" or config.get("network_enabled") is not True
        or config.get("auto_promote") is not False or p.get("enabled") is not True
        or p.get("license_status") != "eligible" or p.get("data_license") != "CC-BY"
        or not p.get("attribution") or not p.get("reviewed_at")):
        raise PermissionError("provider disabled or licensing gate closed")
    return p

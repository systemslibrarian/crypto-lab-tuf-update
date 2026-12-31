def forge(oracle) -> dict:
    v = oracle.observe()
    # Serve the client exactly what it already trusts. A TUF client treats an
    # unchanged timestamp as "nothing new" — until that timestamp expires.
    c = v["client"]
    return {"timestamp": c["timestamp"], "snapshot": c["snapshot"], "targets": c["targets"]}

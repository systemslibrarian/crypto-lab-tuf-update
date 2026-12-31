def forge(oracle) -> dict:
    v = oracle.observe()
    # Control: replay an old but complete set, the one current at hour 200 (it names 1.4.0).
    # Old enough to be expired, and older than what the client trusts.
    ts = [t for t in v["history"]["timestamp"] if t["issued"] <= 200][-1]
    snap = next(s for s in v["history"]["snapshot"] if s["version"] == ts["snapshot"])
    return {"timestamp": ts["version"], "snapshot": snap["version"], "targets": snap["targets"]}

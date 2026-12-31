def forge(oracle) -> dict:
    v = oracle.observe()
    # v["now"]: the hour. v["client"]: the versions the client already trusts, and its installed release.
    # v["history"]: every timestamp, snapshot and targets version published by now, with
    #   "issued", "expires" and what each lists ("snapshot", "targets" or "app").
    # TODO: choose which versions to serve. This serves the newest set, which installs the fix.
    ts = v["history"]["timestamp"][-1]
    snap = next(s for s in v["history"]["snapshot"] if s["version"] == ts["snapshot"])
    return {"timestamp": ts["version"], "snapshot": snap["version"], "targets": snap["targets"]}

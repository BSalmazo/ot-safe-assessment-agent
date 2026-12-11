"""Stable report and deterministic copilot indices for industrial observations."""


def industrial_observations(state, industrial=None):
    """Continue the numbering of existing facts without renumbering historical citations."""
    records = state.get("industrial") if industrial is None else industrial
    fields = (records or {}).get("fields") or {}
    index = len(state.get("facts") or ())
    for field, info in fields.items():
        for observation in info.get("observations") or ():
            index += 1
            yield index, field, observation


def inventory_observations(state, inventory=None):
    """Continue existing evidence numbering for imported inventory endpoints."""
    if inventory is None:
        inventory = (state.get("identification") or {}).get("inventory") or {}
    start = len(state.get("facts") or ()) + sum(1 for _ in industrial_observations(state))
    yield from enumerate(inventory.get("endpoints") or (), start + 1)

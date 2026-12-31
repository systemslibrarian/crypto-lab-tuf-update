"""Public constructor and shared fixture adapter."""

from labkit.game import MirrorGame, fixture_result


def create_game(exercise="tuf-window", random_bytes=None):
    """Create one fresh update to interfere with: you are the mirror."""
    return MirrorGame(exercise) if random_bytes is None else MirrorGame(exercise, random_bytes)


__all__ = ["create_game", "fixture_result"]

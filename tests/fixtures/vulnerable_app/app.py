"""Intentionally vulnerable synthetic fixture for deterministic scanner tests."""


def get_user(conn: object, user_id: str) -> object:
    # Synthetic SQL injection pattern for SAST fixture testing only.
    query = f"SELECT id, email FROM users WHERE id = '{user_id}'"
    return conn.execute(query)  # type: ignore[attr-defined]

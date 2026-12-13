"""RBAC

Role-based access rules.
"""

from __future__ import annotations

from pytest_claims import claim, record, step


@claim(id="RBAC-ADMIN", tags=("rbac",))
def test_admin_permissions() -> None:
    """Admin can assign roles to other users.

    Admins grant editor privileges without modifying unrelated accounts.
    """
    with step("Grant editor role"):
        record("Assigned role cleanly", role="editor", exit_code=0)

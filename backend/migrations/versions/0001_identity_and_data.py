"""Initial identity, multi-tenant schema, and PostgreSQL RLS policies.

Revision ID: 0001_identity_and_data
Revises:
Create Date: 2027-01-01
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from backend.app.database import models
from backend.app.database.base import Base

revision: str = "0001_identity_and_data"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _is_postgresql() -> bool:
    return op.get_context().dialect.name == "postgresql"


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    if _is_postgresql():
        for table_name in models.TENANT_RLS_TABLES:
            op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
            op.execute(
                f"CREATE POLICY {table_name}_tenant_isolation ON {table_name} "
                "USING (organization_id = "
                "NULLIF(current_setting('app.current_org_id', true), '')::uuid) "
                "WITH CHECK (organization_id = "
                "NULLIF(current_setting('app.current_org_id', true), '')::uuid)"
            )

        # Audit logs permit NULL organization_id for pre-organization auth events.
        op.execute("ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY")
        op.execute(
            "CREATE POLICY audit_logs_tenant_isolation ON audit_logs "
            "USING (organization_id IS NULL OR "
            "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid) "
            "WITH CHECK (organization_id IS NULL OR "
            "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)"
        )


def downgrade() -> None:
    if _is_postgresql():
        op.execute("DROP POLICY IF EXISTS audit_logs_tenant_isolation ON audit_logs")
        op.execute("ALTER TABLE audit_logs NO FORCE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE audit_logs DISABLE ROW LEVEL SECURITY")

        for table_name in reversed(models.TENANT_RLS_TABLES):
            op.execute(f"DROP POLICY IF EXISTS {table_name}_tenant_isolation ON {table_name}")
            op.execute(f"ALTER TABLE {table_name} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table_name} DISABLE ROW LEVEL SECURITY")

    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)

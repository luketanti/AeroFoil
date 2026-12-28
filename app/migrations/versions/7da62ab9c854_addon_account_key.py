"""Keep add-on user data separate even if SQLite reuses an account ID."""
import uuid

from alembic import op
import sqlalchemy as sa


revision = "7da62ab9c854"
down_revision = "d8e7f6a5b4c3"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("user", sa.Column("addon_key", sa.String(32)))
    users = sa.table("user", sa.column("id"), sa.column("addon_key"))
    conn = op.get_bind()
    for user_id in conn.execute(sa.select(users.c.id)).scalars().all():
        conn.execute(users.update().where(users.c.id == user_id).values(addon_key=uuid.uuid4().hex))


def downgrade():
    op.drop_column("user", "addon_key")

"""GCP support: service account to impersonate for hosted assessments

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-24 18:00:00
"""
import sqlalchemy as sa
from alembic import op

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('customer_accounts') as batch_op:
        batch_op.add_column(sa.Column('service_account', sa.String(length=320), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('customer_accounts') as batch_op:
        batch_op.drop_column('service_account')

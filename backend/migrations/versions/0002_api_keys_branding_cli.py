"""API keys, white-label branding and CLI scan metadata

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-16 10:00:00
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('api_keys',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('organization_id', sa.Uuid(), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('prefix', sa.String(length=16), nullable=False),
    sa.Column('key_hash', sa.String(length=64), nullable=False),
    sa.Column('created_by_id', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], name=op.f('fk_api_keys_created_by_id_users')),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name=op.f('fk_api_keys_organization_id_organizations')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_api_keys')),
    sa.UniqueConstraint('key_hash', name=op.f('uq_api_keys_key_hash'))
    )
    op.create_index('idx_api_keys_organization', 'api_keys', ['organization_id'], unique=False)

    with op.batch_alter_table('organizations') as batch_op:
        batch_op.add_column(sa.Column('brand_name', sa.String(length=200), nullable=True))
        batch_op.add_column(sa.Column('brand_color', sa.String(length=7), nullable=True))
        batch_op.add_column(sa.Column('brand_logo_key', sa.Text(), nullable=True))

    with op.batch_alter_table('projects') as batch_op:
        batch_op.add_column(sa.Column('client_name', sa.String(length=200), nullable=True))

    with op.batch_alter_table('scans') as batch_op:
        batch_op.add_column(sa.Column('source', sa.String(length=20), server_default='UPLOAD', nullable=False))
        batch_op.add_column(sa.Column('repository', sa.String(length=300), nullable=True))
        batch_op.add_column(sa.Column('branch', sa.String(length=200), nullable=True))
        batch_op.add_column(sa.Column('commit_sha', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('ci_url', sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('scans') as batch_op:
        for col in ('ci_url', 'commit_sha', 'branch', 'repository', 'source'):
            batch_op.drop_column(col)
    with op.batch_alter_table('projects') as batch_op:
        batch_op.drop_column('client_name')
    with op.batch_alter_table('organizations') as batch_op:
        for col in ('brand_logo_key', 'brand_color', 'brand_name'):
            batch_op.drop_column(col)
    op.drop_index('idx_api_keys_organization', table_name='api_keys')
    op.drop_table('api_keys')

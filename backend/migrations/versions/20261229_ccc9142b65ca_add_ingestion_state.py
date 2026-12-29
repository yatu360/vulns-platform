"""add ingestion state

Revision ID: ccc9142b65ca
Revises: 9762ced42937
Create Date: 2026-12-29 00:44:47.574141
"""

import sqlalchemy as sa
from alembic import op

revision = 'ccc9142b65ca'
down_revision = '9762ced42937'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('ingestion_state',
    sa.Column('source', sa.Text(), nullable=False),
    sa.Column('watermark', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('source', name=op.f('pk_ingestion_state'))
    )


def downgrade() -> None:
    op.drop_table('ingestion_state')

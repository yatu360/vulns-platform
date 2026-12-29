"""add nvd fields to cves

Revision ID: 9762ced42937
Revises: a76eae4e8ab9
Create Date: 2026-12-29 00:15:56.514542
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '9762ced42937'
down_revision = 'a76eae4e8ab9'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('cves', sa.Column('vuln_status', sa.Text(), nullable=True))
    op.add_column('cves', sa.Column('cvss_version', sa.Text(), nullable=True))
    op.add_column('cves', sa.Column('source_references', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False))
    op.add_column('cves', sa.Column('published_at', sa.DateTime(timezone=True), nullable=False))
    op.add_column('cves', sa.Column('last_modified_at', sa.DateTime(timezone=True), nullable=False))
    op.alter_column('cves', 'description',
               existing_type=sa.TEXT(),
               nullable=True)


def downgrade() -> None:
    op.execute("UPDATE cves SET description = '' WHERE description IS NULL")
    op.alter_column('cves', 'description',
               existing_type=sa.TEXT(),
               nullable=False)
    op.drop_column('cves', 'last_modified_at')
    op.drop_column('cves', 'published_at')
    op.drop_column('cves', 'source_references')
    op.drop_column('cves', 'cvss_version')
    op.drop_column('cves', 'vuln_status')

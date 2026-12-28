"""create cves table

Revision ID: a76eae4e8ab9
Revises:
Create Date: 2026-12-28 23:30:21.042306
"""

import sqlalchemy as sa
from alembic import op

revision = 'a76eae4e8ab9'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('cves',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=True), nullable=False),
    sa.Column('cve_id', sa.Text(), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('cvss_score', sa.Numeric(precision=3, scale=1), nullable=True),
    sa.Column('cvss_vector', sa.Text(), nullable=True),
    sa.Column('cwe_ids', sa.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name=op.f('ck_cves_cve_id_format')),
    sa.CheckConstraint('cvss_score BETWEEN 0 AND 10', name=op.f('ck_cves_cvss_score_range')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_cves')),
    sa.UniqueConstraint('cve_id', name=op.f('uq_cves_cve_id'))
    )


def downgrade() -> None:
    op.drop_table('cves')

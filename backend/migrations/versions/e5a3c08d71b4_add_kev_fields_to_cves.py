"""add kev fields to cves

Revision ID: e5a3c08d71b4
Revises: b41d7e90c2f8
Create Date: 2026-12-29 11:00:00
"""

import sqlalchemy as sa
from alembic import op

revision = 'e5a3c08d71b4'
down_revision = 'b41d7e90c2f8'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('cves', sa.Column('known_exploited', sa.Boolean(), nullable=True))
    op.add_column('cves', sa.Column('kev_date_added', sa.Date(), nullable=True))
    op.add_column('cves', sa.Column('kev_due_date', sa.Date(), nullable=True))
    op.add_column('cves', sa.Column('kev_catalog_version', sa.Text(), nullable=True))
    op.create_check_constraint(
        op.f('ck_cves_kev_dates_match_flag'),
        'cves',
        '(known_exploited IS TRUE) = (kev_date_added IS NOT NULL) '
        'AND (known_exploited IS TRUE OR kev_due_date IS NULL)',
    )
    op.create_check_constraint(
        op.f('ck_cves_kev_version_matches_flag'),
        'cves',
        '(known_exploited IS NULL) = (kev_catalog_version IS NULL)',
    )


def downgrade() -> None:
    op.drop_constraint(op.f('ck_cves_kev_version_matches_flag'), 'cves', type_='check')
    op.drop_constraint(op.f('ck_cves_kev_dates_match_flag'), 'cves', type_='check')
    op.drop_column('cves', 'kev_catalog_version')
    op.drop_column('cves', 'kev_due_date')
    op.drop_column('cves', 'kev_date_added')
    op.drop_column('cves', 'known_exploited')

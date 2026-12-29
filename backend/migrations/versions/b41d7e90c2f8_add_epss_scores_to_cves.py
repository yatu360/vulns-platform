"""add epss scores to cves

Revision ID: b41d7e90c2f8
Revises: ccc9142b65ca
Create Date: 2026-12-29 10:55:00
"""

import sqlalchemy as sa
from alembic import op

revision = 'b41d7e90c2f8'
down_revision = 'ccc9142b65ca'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('cves', sa.Column('epss_probability', sa.Numeric(precision=6, scale=5), nullable=True))
    op.add_column('cves', sa.Column('epss_percentile', sa.Numeric(precision=6, scale=5), nullable=True))
    op.add_column('cves', sa.Column('epss_date', sa.Date(), nullable=True))
    op.create_check_constraint(op.f('ck_cves_epss_probability_range'), 'cves', 'epss_probability BETWEEN 0 AND 1')
    op.create_check_constraint(op.f('ck_cves_epss_percentile_range'), 'cves', 'epss_percentile BETWEEN 0 AND 1')
    op.create_check_constraint(
        op.f('ck_cves_epss_all_or_none'),
        'cves',
        'num_nulls(epss_probability, epss_percentile, epss_date) IN (0, 3)',
    )


def downgrade() -> None:
    op.drop_constraint(op.f('ck_cves_epss_all_or_none'), 'cves', type_='check')
    op.drop_constraint(op.f('ck_cves_epss_percentile_range'), 'cves', type_='check')
    op.drop_constraint(op.f('ck_cves_epss_probability_range'), 'cves', type_='check')
    op.drop_column('cves', 'epss_date')
    op.drop_column('cves', 'epss_percentile')
    op.drop_column('cves', 'epss_probability')

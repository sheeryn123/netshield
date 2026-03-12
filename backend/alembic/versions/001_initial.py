"""Initial schema

Revision ID: 001_initial
Revises:
Create Date: 2026-03-01 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Users table
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("hashed_password", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=128), nullable=True),
        sa.Column("role", sa.String(length=32), server_default="analyst", nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("last_login", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username"),
        sa.UniqueConstraint("email"),
    )
    op.create_index("ix_users_username", "users", ["username"])
    op.create_index("ix_users_email", "users", ["email"])

    # Traffic records table (hypertable candidate)
    op.create_table(
        "traffic_records",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("src_ip", sa.String(length=45), nullable=False),
        sa.Column("dst_ip", sa.String(length=45), nullable=False),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.SmallInteger(), nullable=False),
        sa.Column("protocol_name", sa.String(length=16), nullable=True),
        sa.Column("packet_size", sa.Integer(), nullable=False),
        sa.Column("payload_size", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("tcp_flags", sa.SmallInteger(), nullable=True),
        sa.Column("ttl", sa.SmallInteger(), nullable=True),
        sa.Column("features", postgresql.JSONB(), nullable=True),
        sa.Column("prediction", sa.String(length=32), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("is_anomaly", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("anomaly_score", sa.Float(), nullable=True),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_traffic_timestamp", "traffic_records", ["timestamp"])
    op.create_index("ix_traffic_src_ip", "traffic_records", ["src_ip"])
    op.create_index("ix_traffic_dst_ip", "traffic_records", ["dst_ip"])
    op.create_index("ix_traffic_prediction", "traffic_records", ["prediction"])
    op.create_index("ix_traffic_flow_id", "traffic_records", ["flow_id"])

    # Flow records table
    op.create_table(
        "flow_records",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=False, unique=True),
        sa.Column("src_ip", sa.String(length=45), nullable=False),
        sa.Column("dst_ip", sa.String(length=45), nullable=False),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.SmallInteger(), nullable=False),
        sa.Column("start_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration", sa.Float(), nullable=True),
        sa.Column("total_packets", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("total_bytes", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("fwd_packets", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("bwd_packets", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("fwd_bytes", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("bwd_bytes", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("bytes_per_second", sa.Float(), nullable=True),
        sa.Column("packets_per_second", sa.Float(), nullable=True),
        sa.Column("avg_packet_size", sa.Float(), nullable=True),
        sa.Column("flow_features", postgresql.JSONB(), nullable=True),
        sa.Column("prediction", sa.String(length=32), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_flow_flow_id", "flow_records", ["flow_id"])
    op.create_index("ix_flow_start_time", "flow_records", ["start_time"])

    # Alerts table
    op.create_table(
        "alerts",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False, unique=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("src_ip", sa.String(length=45), nullable=True),
        sa.Column("dst_ip", sa.String(length=45), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=16), nullable=True),
        sa.Column("threat_type", sa.String(length=32), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("status", sa.String(length=32), server_default="open", nullable=False),
        sa.Column("assigned_to", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolution_notes", sa.Text(), nullable=True),
        sa.Column("related_flow_id", sa.String(length=64), nullable=True),
        sa.Column("raw_evidence", postgresql.JSONB(), nullable=True),
        sa.Column("aggregation_key", sa.String(length=128), nullable=True),
        sa.Column("occurrence_count", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_alert_id", "alerts", ["alert_id"])
    op.create_index("ix_alert_timestamp", "alerts", ["timestamp"])
    op.create_index("ix_alert_severity", "alerts", ["severity"])
    op.create_index("ix_alert_status", "alerts", ["status"])
    op.create_index("ix_alert_category", "alerts", ["category"])
    op.create_index("ix_alert_aggregation_key", "alerts", ["aggregation_key"])

    # Alert rules table
    op.create_table(
        "alert_rules",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("conditions", postgresql.JSONB(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("cooldown_seconds", sa.Integer(), server_default=sa.text("300"), nullable=False),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    # Threat events table
    op.create_table(
        "threat_events",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("threat_type", sa.String(length=32), nullable=False),
        sa.Column("sub_type", sa.String(length=64), nullable=True),
        sa.Column("src_ip", sa.String(length=45), nullable=False),
        sa.Column("dst_ip", sa.String(length=45), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("model_version", sa.String(length=32), nullable=True),
        sa.Column("features", postgresql.JSONB(), nullable=True),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.Column("alert_id", sa.String(length=36), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_threat_timestamp", "threat_events", ["timestamp"])
    op.create_index("ix_threat_type", "threat_events", ["threat_type"])
    op.create_index("ix_threat_src_ip", "threat_events", ["src_ip"])

    # Threat intelligence table
    op.create_table(
        "threat_intelligence",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("indicator_value", sa.String(length=255), nullable=False),
        sa.Column("threat_type", sa.String(length=64), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("source", sa.String(length=128), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ti_indicator", "threat_intelligence", ["indicator_type", "indicator_value"])

    # Try to enable TimescaleDB hypertable for traffic_records
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
                PERFORM create_hypertable('traffic_records', 'timestamp',
                    migrate_data => true, if_not_exists => true);
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.drop_table("threat_intelligence")
    op.drop_table("threat_events")
    op.drop_table("alert_rules")
    op.drop_table("alerts")
    op.drop_table("flow_records")
    op.drop_table("traffic_records")
    op.drop_table("users")

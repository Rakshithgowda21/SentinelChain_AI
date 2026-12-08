from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = "sqlite:///./sentinelchain.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

# Enable WAL mode for lightweight local performance without heavy DB servers
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class CoilProduct(Base):
    __tablename__ = "coil_products"

    id = Column(Integer, primary_key=True, index=True)
    coil_id = Column(String, unique=True, index=True, nullable=False)
    batch_id = Column(String, index=True, nullable=False)
    carton_id = Column(String, index=True, nullable=True)
    scratch_pin_hash = Column(String, nullable=False)
    scratch_pin_claimed = Column(Boolean, default=False)
    current_custody = Column(String, default="FACTORY")  # FACTORY | DISTRIBUTOR | RETAILER
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ScanLog(Base):
    __tablename__ = "scan_logs"

    id = Column(Integer, primary_key=True, index=True)
    coil_id = Column(String, ForeignKey("coil_products.coil_id"), index=True, nullable=False)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    status = Column(String, nullable=False)  # GENUINE | COUNTERFEIT_SIG | REUSED_PIN | ANOMALY
    reason = Column(Text, nullable=True)
    scanned_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class LedgerEvent(Base):
    __tablename__ = "ledger_events"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String, nullable=False)  # MINT | HANDOVER | SCAN
    payload_json = Column(Text, nullable=False)
    prev_hash = Column(String, nullable=False)
    current_hash = Column(String, unique=True, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
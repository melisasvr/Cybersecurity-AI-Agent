"""
CAI - Cybersecurity AI Agent
Database layer using SQLite + SQLAlchemy
"""

import json
from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, Float
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

Base = declarative_base()
engine = create_engine("sqlite:///cai_data.db", echo=False)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Session(Base):
    __tablename__ = "sessions"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False)
    mode = Column(String(50), nullable=False)  # offensive / defensive / recon
    target = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(Integer, nullable=False)
    severity = Column(String(20), nullable=False)   # critical / high / medium / low / info
    category = Column(String(100), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=True)
    cvss_score = Column(Float, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class ChatMessage(Base):
    __tablename__ = "chat_messages"
    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(Integer, nullable=False)
    role = Column(String(20), nullable=False)   # user / assistant / tool
    content = Column(Text, nullable=False)
    tool_name = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class ScanResult(Base):
    __tablename__ = "scan_results"
    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(Integer, nullable=False)
    scan_type = Column(String(50), nullable=False)
    target = Column(String(255), nullable=False)
    result_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


def init_db():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ─── Helper functions ────────────────────────────────────────────────────────

def create_session(name: str, mode: str, target: str = "") -> int:
    db = SessionLocal()
    s = Session(name=name, mode=mode, target=target)
    db.add(s)
    db.commit()
    db.refresh(s)
    sid = s.id
    db.close()
    return sid


def get_all_sessions():
    db = SessionLocal()
    rows = db.query(Session).order_by(Session.created_at.desc()).all()
    db.close()
    return rows


def add_finding(session_id, severity, category, title, description, recommendation="", cvss_score=None):
    db = SessionLocal()
    f = Finding(
        session_id=session_id,
        severity=severity,
        category=category,
        title=title,
        description=description,
        recommendation=recommendation,
        cvss_score=cvss_score,
    )
    db.add(f)
    db.commit()
    db.close()


def get_findings(session_id):
    db = SessionLocal()
    rows = db.query(Finding).filter(Finding.session_id == session_id).order_by(Finding.created_at).all()
    db.close()
    return rows


def add_chat_message(session_id, role, content, tool_name=None):
    db = SessionLocal()
    m = ChatMessage(session_id=session_id, role=role, content=content, tool_name=tool_name)
    db.add(m)
    db.commit()
    db.close()


def get_chat_history(session_id):
    db = SessionLocal()
    rows = db.query(ChatMessage).filter(ChatMessage.session_id == session_id).order_by(ChatMessage.created_at).all()
    db.close()
    return rows


def add_scan_result(session_id, scan_type, target, result_dict):
    db = SessionLocal()
    sr = ScanResult(
        session_id=session_id,
        scan_type=scan_type,
        target=target,
        result_json=json.dumps(result_dict),
    )
    db.add(sr)
    db.commit()
    db.close()


def get_scan_results(session_id):
    db = SessionLocal()
    rows = db.query(ScanResult).filter(ScanResult.session_id == session_id).order_by(ScanResult.created_at).all()
    db.close()
    return [{"scan_type": r.scan_type, "target": r.target, "result": json.loads(r.result_json), "created_at": r.created_at} for r in rows]

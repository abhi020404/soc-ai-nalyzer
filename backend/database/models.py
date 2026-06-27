from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship
import datetime
from backend.database.session import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    notes = relationship("AnalystNote", back_populates="author")

class IOCRecord(Base):
    __tablename__ = "ioc_records"

    id = Column(Integer, primary_key=True, index=True)
    value = Column(String, unique=True, index=True, nullable=False)
    type = Column(String, index=True, nullable=False)  # IP, Domain, URL, MD5, SHA256, Email, IPv6
    risk_score = Column(Float, default=0.0)             # 0 to 100
    risk_level = Column(String, default="Info")        # Critical, High, Medium, Low, Info
    status = Column(String, default="analyzed")        # analyzed, pending, error
    is_favorite = Column(Boolean, default=False)
    tags = Column(String, default="")                  # Comma-separated tags (e.g. "Phishing, APT")
    
    # Store aggregated details as JSON
    raw_data = Column(JSON, nullable=True)             # Full aggregated responses
    normalized_data = Column(JSON, nullable=True)      # Structured details for UI
    ai_summary = Column(Text, nullable=True)           # AI generated narrative
    
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    # Relationships
    notes = relationship("AnalystNote", back_populates="ioc", cascade="all, delete-orphan")
    attachments = relationship("Attachment", back_populates="ioc", cascade="all, delete-orphan")

class AnalystNote(Base):
    __tablename__ = "analyst_notes"

    id = Column(Integer, primary_key=True, index=True)
    ioc_id = Column(Integer, ForeignKey("ioc_records.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    content = Column(Text, nullable=False)
    type = Column(String, default="comment")           # comment, yara, sigma, log_snippet
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    ioc = relationship("IOCRecord", back_populates="notes")
    author = relationship("User", back_populates="notes")
    attachments = relationship("Attachment", back_populates="note", cascade="all, delete-orphan")

class Attachment(Base):
    __tablename__ = "attachments"

    id = Column(Integer, primary_key=True, index=True)
    ioc_id = Column(Integer, ForeignKey("ioc_records.id"), nullable=False)
    note_id = Column(Integer, ForeignKey("analyst_notes.id"), nullable=True)
    filename = Column(String, nullable=False)
    filepath = Column(String, nullable=False)
    file_type = Column(String, nullable=False)         # pcap, image, txt, log, etc.
    file_size = Column(Integer, nullable=False)        # in bytes
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    ioc = relationship("IOCRecord", back_populates="attachments")
    note = relationship("AnalystNote", back_populates="attachments")

class SearchHistory(Base):
    __tablename__ = "search_history"

    id = Column(Integer, primary_key=True, index=True)
    value = Column(String, nullable=False)
    type = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)

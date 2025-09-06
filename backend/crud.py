from sqlalchemy.orm import Session
from sqlalchemy import and_
from typing import List, Optional
import uuid

from models import User, Document, SensitiveDataFinding, DocumentPermission, AuditLog
from schemas import UserCreate
from auth import get_password_hash

def get_user(db: Session, user_id: uuid.UUID):
    return db.query(User).filter(User.id == user_id).first()

def get_user_by_email(db: Session, email: str):
    return db.query(User).filter(User.email == email).first()

def get_all_users(db: Session, skip: int = 0, limit: int = 100):
    return db.query(User).offset(skip).limit(limit).all()

def create_user(db: Session, user: UserCreate):
    hashed_password = get_password_hash(user.password)
    db_user = User(
        email=user.email,
        hashed_password=hashed_password,
        full_name=user.full_name
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

def create_document(db: Session, filename: str, original_filename: str, file_path: str, 
                   file_size: int, file_type: str, owner_id: uuid.UUID):
    db_document = Document(
        filename=filename,
        original_filename=original_filename,
        file_path=file_path,
        file_size=file_size,
        file_type=file_type,
        owner_id=owner_id
    )
    db.add(db_document)
    db.commit()
    db.refresh(db_document)
    return db_document

def get_document(db: Session, document_id: uuid.UUID):
    return db.query(Document).filter(Document.id == document_id).first()

def get_user_documents(db: Session, user_id: uuid.UUID):
    # Get documents owned by user or shared with user
    owned_docs = db.query(Document).filter(Document.owner_id == user_id).all()
    
    shared_docs = db.query(Document).join(DocumentPermission).filter(
        DocumentPermission.user_id == user_id
    ).all()
    
    # Combine and deduplicate
    all_docs = {doc.id: doc for doc in owned_docs + shared_docs}
    return list(all_docs.values())

def get_all_documents(db: Session, skip: int = 0, limit: int = 100):
    return db.query(Document).offset(skip).limit(limit).all()

def update_document_status(db: Session, document_id: uuid.UUID, status: str, 
                          scan_completed: bool = False, has_sensitive_data: bool = False):
    document = db.query(Document).filter(Document.id == document_id).first()
    if document:
        document.status = status
        document.scan_completed = scan_completed
        document.has_sensitive_data = has_sensitive_data
        db.commit()
        db.refresh(document)
    return document

def create_sensitive_finding(db: Session, document_id: uuid.UUID, data_type: str, 
                           content: str, confidence: float, position_start: int = None,
                           position_end: int = None, page_number: int = None):
    finding = SensitiveDataFinding(
        document_id=document_id,
        data_type=data_type,
        content=content,
        confidence=confidence,
        position_start=position_start,
        position_end=position_end,
        page_number=page_number
    )
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return finding

def get_sensitive_findings(db: Session, document_id: uuid.UUID):
    return db.query(SensitiveDataFinding).filter(
        SensitiveDataFinding.document_id == document_id
    ).all()

def create_document_permission(db: Session, document_id: uuid.UUID, user_id: uuid.UUID,
                             permission_type: str, granted_by: uuid.UUID):
    permission = DocumentPermission(
        document_id=document_id,
        user_id=user_id,
        permission_type=permission_type,
        granted_by=granted_by
    )
    db.add(permission)
    db.commit()
    db.refresh(permission)
    return permission

def get_document_permissions(db: Session, document_id: uuid.UUID):
    return db.query(DocumentPermission).filter(
        DocumentPermission.document_id == document_id
    ).all()

def has_document_access(db: Session, document_id: uuid.UUID, user_id: uuid.UUID):
    # Check if user owns the document
    document = db.query(Document).filter(
        and_(Document.id == document_id, Document.owner_id == user_id)
    ).first()
    
    if document:
        return True
    
    # Check if user has permission
    permission = db.query(DocumentPermission).filter(
        and_(DocumentPermission.document_id == document_id, 
             DocumentPermission.user_id == user_id)
    ).first()
    
    return permission is not None

def delete_document(db: Session, document_id: uuid.UUID):
    document = db.query(Document).filter(Document.id == document_id).first()
    if document:
        db.delete(document)
        db.commit()
        return True
    return False

def create_audit_log(db: Session, user_id: uuid.UUID = None, document_id: uuid.UUID = None,
                    action: str = None, details: dict = None, ip_address: str = None,
                    user_agent: str = None):
    log = AuditLog(
        user_id=user_id,
        document_id=document_id,
        action=action,
        details=details,
        ip_address=ip_address,
        user_agent=user_agent
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return log

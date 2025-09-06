import os
import uuid
import asyncio
import logging
from typing import List, Optional
from fastapi import UploadFile, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
import aiofiles
from pathlib import Path
import PyPDF2
from docx import Document as DocxDocument

from models import Document, User
from schemas import DocumentResponse, SensitiveDataFinding
from crud import (
    create_document, get_document, get_user_documents, get_all_documents,
    update_document_status, create_sensitive_finding, get_sensitive_findings,
    has_document_access, delete_document, create_document_permission,
    get_user_by_email, create_audit_log
)
from sensitive_data_detector import SensitiveDataDetector

class DocumentService:
    def __init__(self):
        self.upload_dir = Path(os.getenv("UPLOAD_DIR", "./uploads"))
        self.upload_dir.mkdir(exist_ok=True)
        self.detector = SensitiveDataDetector()
        self.logger = logging.getLogger(__name__)
    
    async def save_document(self, file: UploadFile, owner_id: uuid.UUID, db: Session) -> Document:
        """Save uploaded document to filesystem and database"""
        
        # Generate unique filename
        file_extension = Path(file.filename).suffix
        unique_filename = f"{uuid.uuid4()}{file_extension}"
        file_path = self.upload_dir / unique_filename
        
        # Save file to disk
        async with aiofiles.open(file_path, 'wb') as f:
            content = await file.read()
            await f.write(content)
        
        # Normalize file type to shorter values for database storage
        normalized_file_type = self._normalize_file_type(file.content_type, file.filename)
        
        # Create database record
        document = create_document(
            db=db,
            filename=unique_filename,
            original_filename=file.filename,
            file_path=str(file_path),
            file_size=len(content),
            file_type=normalized_file_type,
            owner_id=owner_id
        )
        
        # Log action
        create_audit_log(
            db=db,
            user_id=owner_id,
            document_id=document.id,
            action="document_uploaded",
            details={"filename": file.filename, "size": len(content)}
        )
        
        return document
    
    async def scan_document_async(self, document_id: uuid.UUID, db: Session):
        """Asynchronously scan document for sensitive data"""
        try:
            # Get document
            document = get_document(db, document_id)
            if not document:
                return
            
            # Extract text from document
            text_content = await self._extract_text(document.file_path, document.file_type)
            
            if not text_content:
                update_document_status(db, document_id, "error")
                return
            
            # Detect sensitive data (now async)
            findings = await self.detector.detect_sensitive_data(text_content)
            
            # Save findings to database
            has_sensitive = len(findings) > 0
            for finding in findings:
                create_sensitive_finding(
                    db=db,
                    document_id=document_id,
                    data_type=finding["data_type"],
                    content=finding["content"],
                    confidence=finding["confidence"],
                    position_start=finding.get("position_start"),
                    position_end=finding.get("position_end")
                )
            
            # Update document status
            status = "has_sensitive_data" if has_sensitive else "ready"
            update_document_status(
                db=db,
                document_id=document_id,
                status=status,
                scan_completed=True,
                has_sensitive_data=has_sensitive
            )
            
            # Log scan completion
            create_audit_log(
                db=db,
                document_id=document_id,
                action="document_scanned",
                details={
                    "findings_count": len(findings),
                    "has_sensitive_data": has_sensitive,
                    "status": status
                }
            )
            
        except Exception as e:
            # Update status to error
            update_document_status(db, document_id, "error")
            create_audit_log(
                db=db,
                document_id=document_id,
                action="scan_error",
                details={"error": str(e)}
            )
    
    async def _extract_text(self, file_path: str, file_type: str) -> str:
        """Extract text content from document"""
        self.logger.info(f"Starting text extraction from {file_path}, type: {file_type}")
        try:
            if file_type.endswith("pdf"):
                self.logger.info("Extracting text from PDF document")
                text = await self._extract_pdf_text(file_path)
                self.logger.info(f"PDF text extraction completed, extracted {len(text)} characters")
                return text
            elif file_type.endswith("docx"):
                self.logger.info("Extracting text from DOCX document")
                text = await self._extract_docx_text(file_path)
                self.logger.info(f"DOCX text extraction completed, extracted {len(text)} characters")
                return text
            else:
                self.logger.warning(f"Unsupported file type for text extraction: {file_type}")
                return ""
        except Exception as e:
            self.logger.error(f"Text extraction failed for {file_path}: {str(e)}")
            print(f"Text extraction error: {e}")
            return ""
    
    async def _extract_pdf_text(self, file_path: str) -> str:
        """Extract text from PDF file"""
        text = ""
        try:
            with open(file_path, 'rb') as file:
                pdf_reader = PyPDF2.PdfReader(file)
                for page in pdf_reader.pages:
                    text += page.extract_text() + "\n"

            print(text)
        except Exception as e:
            print(f"PDF extraction error: {e}")
        return text
    
    async def _extract_docx_text(self, file_path: str) -> str:
        """Extract text (paragraphs + tables) from DOCX file"""
        text = []
        try:
            print(file_path)
            doc = DocxDocument(file_path)
            for paragraph in doc.paragraphs:
                if paragraph.text.strip():
                    text.append(paragraph.text.strip())
    
            # --- Bảng biểu ---
            for table in doc.tables:
                for row in table.rows:
                    row_data = [cell.text.strip() for cell in row.cells]
                    if any(row_data):  # bỏ qua dòng trống
                        text.append("\t".join(row_data))  # nối bằng tab để dễ phân biệt cột
    
        except Exception as e:
            print(f"DOCX extraction error: {e}")
    
        return "\n".join(text)
    
    def get_user_documents(self, user_id: uuid.UUID, db: Session) -> List[DocumentResponse]:
        """Get all documents accessible by user"""
        documents = get_user_documents(db, user_id)
        return [DocumentResponse.from_orm(doc) for doc in documents]
    
    def get_all_documents(self, db: Session) -> List[DocumentResponse]:
        """Get all documents (admin only)"""
        documents = get_all_documents(db)
        return [DocumentResponse.from_orm(doc) for doc in documents]
    
    def get_document_by_id(self, document_id: str, user_id: uuid.UUID, db: Session) -> Optional[DocumentResponse]:
        """Get specific document if user has access"""
        try:
            doc_uuid = uuid.UUID(document_id)
        except ValueError:
            return None
        
        if not has_document_access(db, doc_uuid, user_id):
            return None
        
        document = get_document(db, doc_uuid)
        if document:
            return DocumentResponse.from_orm(document)
        return None
    
    def get_sensitive_data_findings(self, document_id: str, db: Session) -> List[SensitiveDataFinding]:
        """Get sensitive data findings for document"""
        try:
            doc_uuid = uuid.UUID(document_id)
        except ValueError:
            return []
        
        findings = get_sensitive_findings(db, doc_uuid)
        return [SensitiveDataFinding.from_orm(finding) for finding in findings]
    
    async def download_document(self, document_id: str, user_id: uuid.UUID, db: Session):
        """Download document file"""
        try:
            doc_uuid = uuid.UUID(document_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid document ID")
        
        if not has_document_access(db, doc_uuid, user_id):
            raise HTTPException(status_code=403, detail="Access denied")
        
        document = get_document(db, doc_uuid)
        if not document:
            raise HTTPException(status_code=404, detail="Document not found")
        
        if not os.path.exists(document.file_path):
            raise HTTPException(status_code=404, detail="File not found on disk")
        
        # Log download
        create_audit_log(
            db=db,
            user_id=user_id,
            document_id=doc_uuid,
            action="document_downloaded",
            details={"filename": document.original_filename}
        )
        
        return FileResponse(
            path=document.file_path,
            filename=document.original_filename,
            media_type=document.file_type
        )
    
    def share_document(self, document_id: str, user_email: str, permission_type: str, 
                      owner_id: uuid.UUID, db: Session):
        """Share document with another user"""
        try:
            doc_uuid = uuid.UUID(document_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid document ID")
        
        # Check if current user owns the document
        document = get_document(db, doc_uuid)
        if not document or document.owner_id != owner_id:
            raise HTTPException(status_code=403, detail="Only document owner can share")
        
        # Find target user
        target_user = get_user_by_email(db, user_email)
        if not target_user:
            raise HTTPException(status_code=404, detail="User not found")
        
        # Create permission
        permission = create_document_permission(
            db=db,
            document_id=doc_uuid,
            user_id=target_user.id,
            permission_type=permission_type,
            granted_by=owner_id
        )
        
        # Log sharing
        create_audit_log(
            db=db,
            user_id=owner_id,
            document_id=doc_uuid,
            action="document_shared",
            details={
                "shared_with": user_email,
                "permission_type": permission_type
            }
        )
        
        return {"message": "Document shared successfully"}
    
    def delete_document(self, document_id: str, user_id: uuid.UUID, db: Session) -> bool:
        """Delete document (owner only)"""
        try:
            doc_uuid = uuid.UUID(document_id)
        except ValueError:
            return False
        
        # Check ownership
        document = get_document(db, doc_uuid)
        if not document or document.owner_id != user_id:
            return False
        
        # Delete file from disk
        try:
            if os.path.exists(document.file_path):
                os.remove(document.file_path)
        except Exception as e:
            print(f"Error deleting file: {e}")
        
        # Delete from database
        success = delete_document(db, doc_uuid)
        
        if success:
            # Log deletion
            create_audit_log(
                db=db,
                user_id=user_id,
                document_id=doc_uuid,
                action="document_deleted",
                details={"filename": document.original_filename}
            )
        
        return success

    def _normalize_file_type(self, content_type: str, filename: str) -> str:
        """
        Normalize file type to shorter values for database storage
        Maps long MIME types to shorter, standardized values
        """
        # Handle None or empty content type
        if not content_type:
            # Fallback to file extension
            extension = Path(filename).suffix.lower() if filename else ""
            if extension == ".pdf":
                return "pdf"
            elif extension == ".docx":
                return "docx"
            else:
                return "unknown"
        
        # Normalize common MIME types to shorter values
        mime_type_mapping = {
            "application/pdf": "pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
            "application/msword": "doc",
            "text/plain": "txt",
            "image/jpeg": "jpg",
            "image/png": "png",
            "image/gif": "gif",
            "application/zip": "zip",
            "application/x-zip-compressed": "zip"
        }
        
        # Return normalized type or original if not in mapping
        normalized = mime_type_mapping.get(content_type.lower())
        if normalized:
            return normalized
        
        # If not in mapping, truncate to fit database constraint
        return content_type[:99] if len(content_type) > 99 else content_type

from pydantic import BaseModel, EmailStr
from typing import Optional, List
from datetime import datetime
import uuid

class UserBase(BaseModel):
    email: EmailStr
    full_name: str

class UserCreate(UserBase):
    password: str

class User(UserBase):
    id: uuid.UUID
    is_active: bool
    is_admin: bool
    created_at: datetime

    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    email: Optional[str] = None

class DocumentBase(BaseModel):
    original_filename: str
    file_type: str

class DocumentCreate(DocumentBase):
    filename: str
    file_path: str
    file_size: int
    owner_id: uuid.UUID

class DocumentResponse(DocumentBase):
    id: uuid.UUID
    filename: str
    file_size: int
    status: str
    scan_completed: bool
    has_sensitive_data: bool
    created_at: datetime
    owner_id: uuid.UUID

    class Config:
        from_attributes = True

class SensitiveDataFinding(BaseModel):
    id: uuid.UUID
    document_id: uuid.UUID
    data_type: str
    content: str
    confidence: float
    position_start: Optional[int]
    position_end: Optional[int]
    page_number: Optional[int]
    created_at: datetime

    class Config:
        from_attributes = True

class DocumentPermission(BaseModel):
    id: uuid.UUID
    document_id: uuid.UUID
    user_id: uuid.UUID
    permission_type: str
    granted_by: uuid.UUID
    created_at: datetime

    class Config:
        from_attributes = True

class ShareDocumentRequest(BaseModel):
    user_email: EmailStr
    permission_type: str = "read"

from fastapi import FastAPI, Depends, HTTPException, status, UploadFile, File, Form
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from typing import List, Optional
import uvicorn
import os
from dotenv import load_dotenv

from database import get_db, engine
from models import Base
from auth import authenticate_user, create_access_token, get_current_user, get_password_hash
from schemas import UserCreate, User, Token, DocumentResponse, SensitiveDataFinding
from document_service import DocumentService
from sensitive_data_detector import SensitiveDataDetector
from document_viewer import DocumentViewer

# Load environment variables
load_dotenv()

# Create database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Document Management System",
    description="AI-powered document management with sensitive data detection",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://frontend:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# Initialize services
document_service = DocumentService()
sensitive_detector = SensitiveDataDetector()
document_viewer = DocumentViewer()

@app.get("/")
async def root():
    return {"message": "Document Management System API", "version": "1.0.0"}

@app.post("/token", response_model=Token)
async def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    user = authenticate_user(db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token = create_access_token(data={"sub": user.email})
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/register", response_model=User)
async def register_user(user: UserCreate, db: Session = Depends(get_db)):
    try:
        print(f"Registration attempt for email: {user.email}")
        from crud import get_user_by_email, create_user
        
        db_user = get_user_by_email(db, email=user.email)
        if db_user:
            print(f"Email already exists: {user.email}")
            raise HTTPException(status_code=400, detail="Email already registered")
        
        print(f"Creating new user: {user.email}")
        created_user = create_user(db=db, user=user)
        print(f"User created successfully: {created_user.id}")
        return created_user
        
    except HTTPException:
        raise
    except Exception as e:
        print(f"Registration error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Registration failed: {str(e)}")

@app.get("/users/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

@app.post("/documents/upload")
async def upload_document(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Validate file type
    allowed_types = ["application/pdf", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"]
    if file.content_type not in allowed_types:
        raise HTTPException(
            status_code=400,
            detail="Only PDF and DOCX files are supported"
        )
    
    # Validate file size (50MB limit)
    max_size = int(os.getenv("MAX_FILE_SIZE", 50000000))
    if file.size > max_size:
        raise HTTPException(
            status_code=400,
            detail=f"File size exceeds maximum limit of {max_size/1000000}MB"
        )
    
    try:
        # Save document
        document = await document_service.save_document(file, current_user.id, db)
        
        # Start background scanning
        await document_service.scan_document_async(document.id, db)
        
        return {
            "message": "Document uploaded successfully",
            "document_id": document.id,
            "status": "processing"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")

@app.get("/documents", response_model=List[DocumentResponse])
async def list_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    return document_service.get_user_documents(current_user.id, db)

@app.get("/documents/{document_id}", response_model=DocumentResponse)
async def get_document(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    document = document_service.get_document_by_id(document_id, current_user.id, db)
    if not document:
        raise HTTPException(status_code=404, detail="Document not found")
    return document

@app.get("/documents/{document_id}/sensitive-data", response_model=List[SensitiveDataFinding])
async def get_document_sensitive_data(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Check if user has access to document
    document = document_service.get_document_by_id(document_id, current_user.id, db)
    if not document:
        raise HTTPException(status_code=404, detail="Document not found")
    
    return document_service.get_sensitive_data_findings(document_id, db)

@app.get("/documents/{document_id}/view")
async def view_document_with_highlights(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Check if user has access to document
    document = document_service.get_document_by_id(document_id, current_user.id, db)
    if not document:
        raise HTTPException(status_code=404, detail="Document not found")
    
    # Get document file path
    from crud import get_document
    doc_record = get_document(db, document_id)
    if not doc_record:
        raise HTTPException(status_code=404, detail="Document file not found")
    
    # Get sensitive data findings
    findings = document_service.get_sensitive_data_findings(document_id, db)
    findings_dict = [
        {
            'data_type': f.data_type,
            'content': f.content,
            'confidence': f.confidence,
            'position_start': f.position_start,
            'position_end': f.position_end,
            'page_number': f.page_number
        }
        for f in findings
    ]
    
    # Get document with highlights
    try:
        document_with_highlights = await document_viewer.get_document_with_highlights(
            doc_record.file_path, 
            findings_dict
        )
        
        return {
            "document": document_with_highlights,
            "sensitive_findings": findings_dict,
            "highlight_css": document_viewer.create_highlight_overlay(
                document_with_highlights.get('highlights', {}).get(1, [])
            )
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing document: {str(e)}")

@app.get("/documents/{document_id}/download")
async def download_document(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    return await document_service.download_document(document_id, current_user.id, db)

@app.post("/documents/{document_id}/share")
async def share_document(
    document_id: str,
    user_email: str = Form(...),
    permission_type: str = Form("read"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    return document_service.share_document(document_id, user_email, permission_type, current_user.id, db)

@app.delete("/documents/{document_id}")
async def delete_document(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    success = document_service.delete_document(document_id, current_user.id, db)
    if not success:
        raise HTTPException(status_code=404, detail="Document not found")
    return {"message": "Document deleted successfully"}

# Admin endpoints
@app.get("/admin/documents", response_model=List[DocumentResponse])
async def admin_list_all_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    
    return document_service.get_all_documents(db)

@app.get("/admin/users", response_model=List[User])
async def admin_list_users(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    
    from crud import get_all_users
    return get_all_users(db)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)

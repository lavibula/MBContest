# Internal Document Management System with AI Sensitive Data Detection

## Overview
A comprehensive document management system that automatically detects sensitive information in uploaded documents using AI technology.

## Features
- User authentication and authorization
- Document upload (PDF, DOCX)
- AI-powered sensitive data detection
- Document viewing with sensitive data highlighting
- Document sharing and permissions management
- Admin panel for system management

## Technology Stack
- **Backend**: FastAPI (Python)
- **Frontend**: React
- **Database**: PostgreSQL
- **AI/ML**: spaCy, Claude API, regex patterns for Vietnamese sensitive data
- **Deployment**: Docker & Docker Compose

## Sensitive Data Types Detected

### Thông tin định danh cá nhân
- Chứng minh nhân dân (CMND) - 9 số
- Căn cước công dân (CCCD) - 12 số
- Số hộ chiếu
- Mã số thuế cá nhân
- Số điện thoại, email

### Thông tin cá nhân nhạy cảm (theo Luật BVDLCN)
- Quan điểm chính trị, quan điểm tôn giáo
- Tình trạng sức khỏe và đời tư trong hồ sơ bệnh án
- Nguồn gốc chủng tộc, nguồn gốc dân tộc
- Thông tin về đặc điểm di truyền
- Thuộc tính vật lý, đặc điểm sinh học riêng
- Thông tin về đời sống tình dục, xu hướng tình dục

### Dữ liệu pháp lý và tư pháp
- Dữ liệu về tội phạm, hành vi phạm tội
- Hồ sơ tư pháp, tiền án tiền sự

### Thông tin khách hàng tổ chức tín dụng
- Thông tin định danh khách hàng
- Thông tin về tài khoản, tiền gửi, tài sản gửi
- Thông tin về giao dịch
- Thông tin bên bảo đảm

### Dữ liệu vị trí và bảo mật kỹ thuật
- Dữ liệu vị trí cá nhân qua dịch vụ định vị
- Secret Key, API Key, Access Token
- Session token, JWT
- Mã khóa bí mật người dùng (Password)

## Quick Start
```bash
# Clone and setup
git clone <repository>
cd document-management-system

# Start with Docker Compose
docker-compose up -d

# Access the application
Frontend: http://localhost:3000
Backend API: http://localhost:8000
API Docs: http://localhost:8000/docs
```

## Project Structure
```
├── backend/           # FastAPI backend
├── frontend/          # React frontend
├── docker-compose.yml # Docker orchestration
├── .env              # Environment variables
└── README.md         # This file
```

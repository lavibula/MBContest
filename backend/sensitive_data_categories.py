"""
Vietnamese Sensitive Data Categories Documentation
Based on Vietnamese Personal Data Protection Law and regulations
"""

SENSITIVE_DATA_CATEGORIES = {
    "IDENTIFICATION": {
        "description": "Thông tin định danh cá nhân",
        "types": {
            "cmnd": "Chứng minh nhân dân (9 số)",
            "cccd": "Căn cước công dân (12 số)", 
            "passport": "Số hộ chiếu",
            "tax_code": "Mã số thuế cá nhân",
            "social_insurance": "Số bảo hiểm xã hội"
        }
    },
    
    "PERSONAL_SENSITIVE": {
        "description": "Thông tin cá nhân nhạy cảm theo Luật Bảo vệ dữ liệu cá nhân",
        "types": {
            "political_religious": "Quan điểm chính trị, quan điểm tôn giáo",
            "health_info": "Tình trạng sức khỏe và đời tư được ghi trong hồ sơ bệnh án",
            "ethnic_origin": "Thông tin liên quan đến nguồn gốc chủng tộc, nguồn gốc dân tộc",
            "genetic_info": "Thông tin về đặc điểm di truyền được thừa hưởng hoặc có được của cá nhân",
            "biometric": "Thông tin về thuộc tính vật lý, đặc điểm sinh học riêng của cá nhân",
            "sexual_info": "Thông tin về đời sống tình dục, xu hướng tình dục của cá nhân"
        }
    },
    
    "LEGAL_CRIMINAL": {
        "description": "Dữ liệu pháp lý và tư pháp",
        "types": {
            "criminal_record": "Dữ liệu về tội phạm, hành vi phạm tội được thu thập, lưu trữ bởi các cơ quan thực thi pháp luật"
        }
    },
    
    "FINANCIAL_BANKING": {
        "description": "Thông tin khách hàng tổ chức tín dụng",
        "types": {
            "bank_account": "Thông tin về tài khoản ngân hàng",
            "bank_deposit": "Thông tin về tiền gửi",
            "bank_asset": "Thông tin về tài sản gửi",
            "bank_transaction": "Thông tin về giao dịch",
            "bank_guarantee": "Thông tin về tổ chức, cá nhân là bên bảo đảm tại tổ chức tín dụng"
        }
    },
    
    "LOCATION_TRACKING": {
        "description": "Dữ liệu vị trí cá nhân",
        "types": {
            "location_data": "Dữ liệu về vị trí của cá nhân được xác định qua dịch vụ định vị"
        }
    },
    
    "TECHNICAL_SECURITY": {
        "description": "Thông tin bảo mật kỹ thuật",
        "types": {
            "api_key": "Secret Key, API Key có thể tận dụng để truy cập trái phép",
            "access_token": "Access Token, session token có thể xác thực trái phép vào hệ thống đích",
            "password": "Mã khóa bí mật người dùng (Password)"
        }
    }
}

# Risk levels for different data types
RISK_LEVELS = {
    "CRITICAL": ["genetic_info", "biometric", "criminal_record", "api_key", "password", "access_token"],
    "HIGH": ["health_info", "political_religious", "sexual_info", "bank_account", "bank_transaction"],
    "MEDIUM": ["ethnic_origin", "location_data", "cmnd", "cccd", "passport"],
    "LOW": ["phone", "email", "tax_code"]
}

def get_data_type_risk_level(data_type: str) -> str:
    """Get risk level for a specific data type"""
    for level, types in RISK_LEVELS.items():
        if data_type in types:
            return level
    return "MEDIUM"  # Default risk level

def get_category_description(data_type: str) -> str:
    """Get Vietnamese description for data type"""
    for category_info in SENSITIVE_DATA_CATEGORIES.values():
        if data_type in category_info["types"]:
            return category_info["types"][data_type]
    return data_type

import os
import asyncio
import logging
from typing import List, Dict, Optional
import anthropic
from dotenv import load_dotenv

load_dotenv()

class ClaudeService:
    def __init__(self):
        self.api_key = os.getenv("CLAUDE_API_KEY")
        self.model = os.getenv("CLAUDE_MODEL", "claude-3-sonnet-20240229")
        # Increased token limit for larger text processing
        self.max_tokens = int(os.getenv("CLAUDE_MAX_TOKENS", "8000"))
        self.logger = logging.getLogger(__name__)
        
        if not self.api_key or self.api_key == "your-claude-api-key-here":
            print("Warning: Claude API key not configured. Claude-based detection will be disabled.")
            self.client = None
        else:
            self.client = anthropic.Anthropic(api_key=self.api_key)
    
    async def analyze_sensitive_data(self, text: str, chunk_info: dict = None) -> List[Dict]:
        """
        Use Claude API to analyze text for Vietnamese sensitive data categories
        Supports chunked text processing for large documents
        """
        if not self.client:
            print("[CONSOLE] Claude API client not available")
            return []
        
        chunk_desc = f" (chunk {chunk_info['chunk_index']+1})" if chunk_info else ""
        print(f"[CONSOLE] Starting Claude AI analysis for text of length: {len(text)} chars (~{len(text.split())} words)")
        self.logger.info(f"Processing document with Claude AI - {len(text)} chars, ~{len(text.split())} words")
        print(f"[CONSOLE] Optimized for larger chunks - processing up to 10k words per API call{chunk_desc}")
        
        try:
            prompt = self._create_analysis_prompt(text, chunk_info)
            print(f"[CONSOLE] Claude API: Sending request to {self.model}...")
            
            # Use streaming for long operations to avoid 10-minute timeout
            response = await asyncio.to_thread(
                self._create_message_with_streaming,
                prompt
            )
            
            print(f"[CONSOLE] Claude API: Response received, parsing results...")
            # Debug: Log raw response for troubleshooting
            print(f"[CONSOLE] Raw Claude response (first 300 chars): {response[:300]}...")
            
            # Parse Claude's response
            findings = self._parse_claude_response(response, chunk_info)
            print(f"[CONSOLE] Claude API: Analysis complete{chunk_desc} - {len(findings)} findings detected")
            
            # Debug: Log parsed findings
            for i, finding in enumerate(findings):
                print(f"[CONSOLE] Finding {i+1}: type='{finding['data_type']}', content='{finding['content'][:50]}...', confidence={finding['confidence']}")
            word_count = len(text.split())
            self.logger.info(f"Claude analysis completed{chunk_desc}: {len(findings)} findings from {word_count} words")
            print(f"[CONSOLE] Processed {word_count} words in single API call - optimized performance")
            return findings
            
        except Exception as e:
            print(f"[CONSOLE] Claude API ERROR{chunk_desc}: {str(e)}")
            self.logger.error(f"Claude API error{chunk_desc}: {str(e)}")
            return []
    
    async def analyze_chunked_document(self, chunks: List[Dict]) -> List[Dict]:
        """
        Analyze a document that has been split into chunks
        """
        all_findings = []
        
        for chunk in chunks:
            chunk_findings = await self.analyze_sensitive_data(
                chunk['text'], 
                chunk_info=chunk
            )
            
            # Adjust positions based on chunk offset
            for finding in chunk_findings:
                if finding.get('position_start') is not None:
                    finding['position_start'] += chunk['start_pos']
                if finding.get('position_end') is not None:
                    finding['position_end'] += chunk['start_pos']
                finding['page_number'] = chunk.get('page_number', 1)
                finding['chunk_id'] = chunk['chunk_id']
            
            all_findings.extend(chunk_findings)
        
        return all_findings
    
    def _create_analysis_prompt(self, text: str, chunk_info: dict = None) -> str:
        """Create a detailed prompt for Claude to analyze Vietnamese sensitive data"""
        chunk_context = ""
        if chunk_info:
            chunk_context = f"""
THÔNG TIN CHUNK:
- Chunk ID: {chunk_info.get('chunk_id', 0)}
- Trang ước tính: {chunk_info.get('page_number', 1)}
- Vị trí trong tài liệu: {chunk_info.get('start_pos', 0)}-{chunk_info.get('end_pos', 0)}
"""
        
        prompt_text = f"""Bạn là một chuyên gia phân tích dữ liệu nhạy cảm cho tài liệu tiếng Việt. Hãy phân tích đoạn văn bản sau và xác định các loại thông tin nhạy cảm theo phân loại chuẩn:

**A) THÔNG TIN ĐỊNH DANH NHẠY CẢM:**

*Thông tin định danh cá nhân:*
- phone: Số điện thoại
- cmnd: Số chứng minh nhân dân (9 số)
- cccd: Số định danh cá nhân/Căn cước công dân (12 số)
- passport: Số hộ chiếu
- driving_license: Số giấy phép lái xe
- license_plate: Số biển số xe
- personal_tax_code: Số mã số thuế cá nhân
- social_insurance: Số bảo hiểm xã hội
- health_insurance: Số thẻ bảo hiểm y tế

*Mã số thuế:*
- organization_tax_code: Mã số thuế tổ chức

*Thông tin tài chính:*
- bank_account: Số tài khoản ngân hàng
- salary_bonus: Thông tin lương thưởng
- card_number: Số thẻ (tín dụng/ghi nợ)

**B) DỮ LIỆU NỘI BỘ NHẠY CẢM:**

*Khóa truy cập hệ thống:*
- secret_key: Secret Key
- api_key: API Key
- access_token: Access Token
- session_token: Session token/JWT

*Mã khóa bí mật người dùng:*
- password: Mật khẩu

{chunk_context}

Văn bản cần phân tích:
{text}

Hãy trả về kết quả dưới dạng JSON với format:
{{
    "findings": [
        {{
            "data_type": "loại_dữ_liệu_theo_danh_sách_trên",
            "content": "nội_dung_tìm_thấy",
            "confidence": 0.95,
            "context": "ngữ_cảnh_xung_quanh",
            "position_start": vị_trí_bắt_đầu,
            "position_end": vị_trí_kết_thúc,
            "category": "A_thong_tin_dinh_danh hoặc B_du_lieu_noi_bo"
        }}
    ]
}}

Lưu ý: 
- Chỉ phát hiện thông tin thực sự nhạy cảm, không phát hiện thông tin công khai
- Đảm bảo độ chính xác cao (confidence >= 0.8)
- Phân loại đúng category: A (Thông tin định danh) hoặc B (Dữ liệu nội bộ)"""
        return prompt_text
    
    def _parse_claude_response(self, response_text: str, chunk_info: dict = None) -> List[Dict]:
        """Parse Claude's JSON response into findings list"""
        try:
            import json
            import re
            
            # Extract JSON from response
            json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
            if not json_match:
                return []
            
            json_str = json_match.group()
            print(f"[DEBUG] Extracted JSON: {json_str[:200]}...")  # Debug JSON extraction
            data = json.loads(json_str)
            
            findings = []
            for i, finding in enumerate(data.get('findings', [])):
                # Debug: Log each finding structure
                print(f"[DEBUG] Raw finding {i+1}: {finding}")
                
                # Fix: Use 'data_type' field instead of 'type' to match Claude response
                data_type = finding.get('data_type', finding.get('type', 'unknown'))
                
                print(f"[DEBUG] Parsed data_type: '{data_type}'")
                
                # Map category to proper format
                category = finding.get('category', 'general')
                if 'A_' in category or 'thong_tin_dinh_danh' in category:
                    category = 'A_thong_tin_dinh_danh'
                elif 'B_' in category or 'du_lieu_noi_bo' in category:
                    category = 'B_du_lieu_noi_bo'
                else:
                    category = 'general'
                
                findings.append({
                    'data_type': data_type,
                    'content': finding.get('content', ''),
                    'confidence': float(finding.get('confidence', 0.5)),
                    'position_start': finding.get('position_start'),
                    'position_end': finding.get('position_end'),
                    'category': category,
                    'detection_method': 'claude_ai'
                })
            
            return findings
            
        except Exception as e:
            print(f"Error parsing Claude response: {e}")
            print(f"Raw response: {response_text[:500]}...")  # Debug: show first 500 chars
            return []
    
    async def get_sensitivity_summary(self, findings: List[Dict]) -> Dict:
        """
        Get a summary of sensitivity analysis from Claude
        """
        if not self.client or not findings:
            return {}
        
        try:
            findings_text = "\n".join([
                f"- {f['data_type']}: {f['content']} (độ tin cậy: {f['confidence']:.2f})"
                for f in findings
            ])
            
            prompt = f"""
Dựa trên các phát hiện thông tin nhạy cảm sau, hãy đưa ra đánh giá tổng quan về mức độ rủi ro:

{findings_text}

Trả về JSON với format:
{{
  "risk_level": "high|medium|low",
  "risk_score": 0.85,
  "summary": "Tóm tắt ngắn gọn về rủi ro",
  "recommendations": ["Khuyến nghị 1", "Khuyến nghị 2"],
  "categories_found": ["danh_mục_1", "danh_mục_2"]
}}
"""
            
            response = await asyncio.to_thread(
                self._create_message_with_streaming,
                prompt,
                1000
            )
            
            import json
            import re
            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())
            
        except Exception as e:
            print(f"Error getting sensitivity summary: {e}")
        
        return {}
    
    def _create_message_with_streaming(self, prompt: str, max_tokens: int = None) -> str:
        """
        Create message with streaming enabled to handle long operations
        """
        if max_tokens is None:
            max_tokens = self.max_tokens
            
        try:
            # Use streaming to avoid 10-minute timeout
            with self.client.messages.stream(
                model=self.model,
                max_tokens=max_tokens,
                messages=[{"role": "user", "content": prompt}]
            ) as stream:
                response_text = ""
                for text in stream.text_stream:
                    response_text += text
                return response_text
                
        except Exception as e:
            print(f"Streaming API error: {e}")
            # Fallback to non-streaming for shorter requests
            try:
                response = self.client.messages.create(
                    model=self.model,
                    max_tokens=max_tokens,
                    messages=[{"role": "user", "content": prompt}]
                )
                return response.content[0].text
            except Exception as fallback_e:
                print(f"Fallback API error: {fallback_e}")
                raise e

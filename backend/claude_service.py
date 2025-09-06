import os
import asyncio
import logging
import json
import re
from typing import List, Dict, Optional
import anthropic
from dotenv import load_dotenv
from openai import OpenAI
load_dotenv()


def get_client():
    """Get the client for file uploads - load API key from env"""
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise ValueError("❌ Missing OPENAI_API_KEY in environment variables")
    client = OpenAI(api_key=api_key)
    return client


class ClaudeService:
    def __init__(self):
        self.api_key = os.getenv("CLAUDE_API_KEY")
        self.model = os.getenv("CLAUDE_MODEL", "claude-3-sonnet-20240229")
        self.max_tokens = int(os.getenv("CLAUDE_MAX_TOKENS", "4000"))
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
        print(f"[CONSOLE] Claude API: Starting analysis{chunk_desc} - {len(text)} characters")
        self.logger.info(f"Starting Claude analysis for text length: {len(text)}{chunk_desc}")
        
        try:
            prompt = self._create_analysis_prompt(text, chunk_info)
            print(f"[CONSOLE] Claude API: Sending request to {self.model}...")
            
            # Use streaming for long operations to avoid 10-minute timeout
            response = await asyncio.to_thread(
                self._create_message_with_streaming,
                prompt
            )
            
            print(f"[CONSOLE] Claude API: Response received, parsing results...")
            # Parse Claude's response
            findings = self._parse_claude_response(response, chunk_info)
            print(f"[CONSOLE] Claude API: Analysis complete{chunk_desc} - {len(findings)} findings detected")
            self.logger.info(f"Claude analysis completed{chunk_desc}: {len(findings)} findings")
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
        
        prompt_text = f"""Bạn là một chuyên gia phân tích dữ liệu nhạy cảm cho tài liệu tiếng Việt. Hãy phân tích đoạn văn bản sau và xác định các loại thông tin nhạy cảm theo phân loại mới:

**Dữ liệu định danh nhạy cảm:**
- phone: Số điện thoại
- cmnd: Số chứng minh nhân dân (9 số)
- cccd: Số định danh cá nhân/Căn cước công dân (12 số)
- passport: Số hộ chiếu
- driving_license: Số giấy phép lái xe
- license_plate: Số biển số xe
- personal_tax_code: Số mã số thuế cá nhân
- social_insurance: Số bảo hiểm xã hội
- health_insurance: Số thẻ bảo hiểm y tế

**Mã định danh tổ chức:**
- organization_tax_code: Mã số thuế tổ chức

**Thông tin tài chính:**
- bank_account: Số tài khoản ngân hàng
- salary_bonus: Thông tin lương thưởng
- card_number: Số thẻ (tín dụng/ghi nợ)

**Dữ liệu nội bộ nhạy cảm:**
- secret_key: Secret Key
- api_key: API Key
- access_token: Access Token
- session_token: Session token/JWT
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
            "position_end": vị_trí_kết_thúc
        }}
    ]
}}
"""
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
            data = json.loads(json_str)
            
            findings = []
            for finding in data.get('findings', []):
                findings.append({
                    'data_type': finding.get('data_type', finding.get('type', 'unknown')),
                    'content': finding.get('content', ''),
                    'confidence': float(finding.get('confidence', 0.5)),
                    'position_start': finding.get('position', {}).get('start'),
                    'position_end': finding.get('position', {}).get('end'),
                    'category': finding.get('category', 'general'),
                    'detection_method': 'claude_ai'
                })
            
            return findings
            
        except Exception as e:
            print(f"Error parsing Claude response: {e}")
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

    async def analyze_pdf_file(self, file_path: str) -> List[Dict]:
        """Analyze PDF file by uploading directly to LLM service"""
        try:
            # TODO: Import the actual client here
            # For now, we'll use a placeholder that needs to be replaced with actual client
            client = get_client()  # You need to implement this based on your client
            
            self.logger.info(f"Starting PDF analysis with LLM for file: {file_path}")
            
            with open(file_path, "rb") as f:
                file_obj = client.files.create(file=f, purpose="assistants")

            
            prompt = """
            /no_think
            Bạn là một chuyên gia phân tích dữ liệu nhạy cảm cho tài liệu tiếng Việt. Hãy phân tích đoạn văn bản sau và xác định các loại thông tin nhạy cảm theo phân loại mới:
            
            **Dữ liệu định danh nhạy cảm:**
            - phone: Số điện thoại
            - cmnd: Số chứng minh nhân dân (9 số)
            - cccd: Số định danh cá nhân/Căn cước công dân (12 số)
            - passport: Số hộ chiếu
            - driving_license: Số giấy phép lái xe
            - license_plate: Số biển số xe
            - personal_tax_code: Số mã số thuế cá nhân
            - social_insurance: Số bảo hiểm xã hội
            - health_insurance: Số thẻ bảo hiểm y tế
            
            **Mã định danh tổ chức:**
            - organization_tax_code: Mã số thuế tổ chức
            
            **Thông tin tài chính:**
            - bank_account: Số tài khoản ngân hàng
            - salary_bonus: Thông tin lương thưởng
            - card_number: Số thẻ (tín dụng/ghi nợ)
            
            **Dữ liệu nội bộ nhạy cảm:**
            - secret_key: Secret Key
            - api_key: API Key
            - access_token: Access Token
            - session_token: Session token/JWT
            - password: Mật khẩu
            
            Hãy trả về kết quả dưới dạng JSON với format:
            {{
                "findings": [
                    {{
                        "data_type": "loại_dữ_liệu_theo_danh_sách_trên",
                        "content": "nội_dung_tìm_thấy",
                        "confidence": 0.95,
                        "context": "ngữ_cảnh_xung_quanh",
                        "position_start": vị_trí_bắt_đầu,
                        "position_end": vị_trí_kết_thúc
                    }}
                ]
            }}
            
            - Lưu ý chỉ trả về JSON string, không giải thích thêm.
            """
            
            # Create response with file attachment
            resp = client.responses.create(
                model="gpt-4.1",
                input=[
                    {
                        "role": "user",
                        "content": [
                            {"type": "input_text", "text": prompt},
                            {"type": "input_file", "file_id": file_obj.id}
                        ]
                    }
                ]
            )
            
            print(f"[CONSOLE] LLM response received: {resp.output_text}")
            
            # Parse the response to extract findings
            findings = self._parse_llm_response(resp.output_text)
            
            self.logger.info(f"PDF analysis completed, found {len(findings)} sensitive data items")
            print(f"[CONSOLE] PDF analysis completed, found {len(findings)} sensitive data items")
            
            return findings
            
        except Exception as e:
            self.logger.error(f"Error in PDF analysis with LLM: {str(e)}")
            print(f"[CONSOLE] ERROR in PDF analysis with LLM: {str(e)}")
            return []
    
    def _parse_llm_response(self, response_text: str) -> List[Dict]:
        """Parse LLM response to extract findings"""
        try:
            # Extract JSON from response
            json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
            if not json_match:
                return []
            
            json_str = json_match.group()
            data = json.loads(json_str)
            
            findings = []
            for finding in data.get('findings', []):
                findings.append({
                    'data_type': finding.get('data_type', 'unknown'),
                    'content': finding.get('content', ''),
                    'confidence': float(finding.get('confidence', 0.5)),
                    'position_start': finding.get('position_start'),
                    'position_end': finding.get('position_end'),
                    'context': finding.get('context', ''),
                    'detection_method': 'llm_pdf_analysis'
                })
            
            return findings
            
        except Exception as e:
            self.logger.error(f"Error parsing LLM response: {e}")
            print(f"[CONSOLE] ERROR parsing LLM response: {e}")
            return []
    
    async def analyze_document(self, file_path: str, file_type: str) -> List[Dict]:
        """
        Unified method to analyze documents - handles both PDF and DOCX files
        - PDF files: Upload directly to LLM service
        - DOCX files: Extract text first, then analyze with Claude
        """
        if file_type.endswith("pdf"):
            return await self.analyze_pdf_file(file_path)
        else:
            # For non-PDF files, this method should not be called directly
            # The caller should extract text first and use analyze_sensitive_data
            raise ValueError(f"Unsupported file type for direct analysis: {file_type}. Use analyze_sensitive_data with extracted text instead.")

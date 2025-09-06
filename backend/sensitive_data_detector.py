import re
import spacy
from typing import List, Dict, Tuple
import os
import asyncio
from claude_service import ClaudeService
from text_chunker import TextChunker

class SensitiveDataDetector:
    def __init__(self):
        # Load spaCy model for NER (fallback to English if Vietnamese not available)
        try:
            self.nlp = spacy.load("vi_core_news_lg")
        except OSError:
            # Fallback to English model if Vietnamese not available
            self.nlp = spacy.load("en_core_web_sm")
        
        # Initialize Claude service for advanced AI detection
        self.claude_service = ClaudeService()
        
        # Initialize text chunker for large documents
        self.text_chunker = TextChunker(max_chunk_size=3000, overlap_size=200)
        
        # Define regex patterns for Vietnamese sensitive data based on new requirements
        self.patterns = {
            # Dữ liệu định danh nhạy cảm - Personal Identification Data
            'phone': [
                r'\b(0|\+84)[1-9]\d{8,9}\b',  # Vietnamese phone numbers
                r'\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b'  # General phone format
            ],
            'cmnd': [
                r'\b\d{9}\b',  # Old CMND format (9 digits)
                r'\bCMND[\s:]?\d{9}\b',
                r'\bChứng minh nhân dân[\s:]?\d{9}\b'
            ],
            'cccd': [
                r'\b\d{12}\b',  # New CCCD format (12 digits)
                r'\bCCCD[\s:]?\d{12}\b',
                r'\bCăn cước công dân[\s:]?\d{12}\b'
            ],
            'passport': [
                r'\b[A-Z]\d{7,8}\b',  # Vietnamese passport format
                r'\bHộ chiếu[\s:]?[A-Z]\d{7,8}\b',
                r'\bPassport[\s:]?[A-Z]\d{7,8}\b'
            ],
            'driving_license': [
                r'\bGPLX[\s:]?[A-Z0-9]{8,12}\b',
                r'\bGiấy phép lái xe[\s:]?[A-Z0-9]{8,12}\b',
                r'\bBằng lái[\s:]?[A-Z0-9]{8,12}\b'
            ],
            'license_plate': [
                r'\b\d{2}[A-Z]-\d{3}\.\d{2}\b',  # Vietnamese license plate format
                r'\b\d{2}[A-Z]\d{4,5}\b',
                r'\bBiển số xe[\s:]?\d{2}[A-Z]-?\d{3,5}\.?\d{0,2}\b'
            ],
            'personal_tax_code': [
                r'\b\d{10}(-\d{3})?\b',  # Vietnamese personal tax code format
                r'\bMST cá nhân[\s:]?\d{10}(-\d{3})?\b',
                r'\bMã số thuế cá nhân[\s:]?\d{10}(-\d{3})?\b'
            ],
            'social_insurance': [
                r'\bBHXH[\s:]?\d{10}\b',
                r'\bBảo hiểm xã hội[\s:]?\d{10}\b',
                r'\bSố BHXH[\s:]?\d{10}\b'
            ],
            'health_insurance': [
                r'\bBHYT[\s:]?[A-Z]{2}\d{13}\b',
                r'\bThẻ bảo hiểm y tế[\s:]?[A-Z]{2}\d{13}\b',
                r'\bSố thẻ BHYT[\s:]?[A-Z]{2}\d{13}\b'
            ],
            
            # Mã định danh tổ chức - Organization Identification
            'organization_tax_code': [
                r'\bMST[\s:]?\d{10}(-\d{3})?\b',
                r'\bMã số thuế[\s:]?\d{10}(-\d{3})?\b',
                r'\bTax code[\s:]?\d{10}(-\d{3})?\b'
            ],
            
            # Thông tin tài chính - Financial Information
            'bank_account': [
                r'\b\d{8,20}\b',  # Bank account numbers
                r'\bSTK[\s:]?\d{8,20}\b',
                r'\bSố tài khoản[\s:]?\d{8,20}\b',
                r'\bAccount[\s:]?\d{8,20}\b'
            ],
            'salary_bonus': [
                r'\bLương[\s:]?\d{1,3}([\.,]\d{3})*[\s]?(VND|đồng|triệu|tỷ)?\b',
                r'\bThưởng[\s:]?\d{1,3}([\.,]\d{3})*[\s]?(VND|đồng|triệu|tỷ)?\b',
                r'\bThu nhập[\s:]?\d{1,3}([\.,]\d{3})*[\s]?(VND|đồng|triệu|tỷ)?\b',
                r'\bSalary[\s:]?\d{1,3}([\.,]\d{3})*[\s]?(VND|USD)?\b'
            ],
            'card_number': [
                r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b',  # Credit/Debit card numbers
                r'\bSố thẻ[\s:]?\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b'
            ],
            
            # Dữ liệu nội bộ nhạy cảm - Internal Sensitive Data
            'secret_key': [
                r'\b[Ss]ecret[_\s]?[Kk]ey[\s:=]+[A-Za-z0-9_-]{20,}\b',
                r'\bSECRET_KEY[\s:=]+[A-Za-z0-9_-]{20,}\b',
                r'\bKhóa bí mật[\s:=]+[A-Za-z0-9_-]{20,}\b'
            ],
            'api_key': [
                r'\b[Aa]pi[_\s]?[Kk]ey[\s:=]+[A-Za-z0-9_-]{20,}\b',
                r'\bAPI_KEY[\s:=]+[A-Za-z0-9_-]{20,}\b',
                r'\bsk-[A-Za-z0-9_-]{20,}\b',  # OpenAI style
                r'\bpk_[A-Za-z0-9_-]{20,}\b',  # Stripe style
                r'\bAKIA[A-Z0-9]{16}\b'  # AWS Access Key
            ],
            'access_token': [
                r'\b[Aa]ccess[_\s]?[Tt]oken[\s:=]+[A-Za-z0-9_-]{20,}\b',
                r'\bACCESS_TOKEN[\s:=]+[A-Za-z0-9_-]{20,}\b',
                r'\bBearer[\s]+[A-Za-z0-9_-]{20,}\b'
            ],
            'session_token': [
                r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b',  # JWT
                r'\b[Ss]ession[_\s]?[Tt]oken[\s:=]+[A-Za-z0-9_-]{20,}\b',
                r'\bSESSION_TOKEN[\s:=]+[A-Za-z0-9_-]{20,}\b'
            ],
            'password': [
                r'\b[Pp]assword[\s:=]+[^\s]{6,}\b',
                r'\bPASSWORD[\s:=]+[^\s]{6,}\b',
                r'\b[Pp]ass[\s:=]+[^\s]{6,}\b',
                r'\b[Mm]ật[\s]?khẩu[\s:=]+[^\s]{6,}\b'
            ]
        }
        
        # Confidence thresholds for different detection methods
        self.confidence_threshold = float(os.getenv("CONFIDENCE_THRESHOLD", "0.8"))
    
    async def detect_sensitive_data(self, text: str) -> List[Dict]:
        """
        Detect sensitive data in text using regex patterns, NLP, and Claude AI
        Supports chunking for large documents
        Returns list of findings with type, content, confidence, and position
        """
        # Check if text needs chunking
        if len(text) > 3000:
            return await self._detect_in_large_document(text)
        else:
            return await self._detect_in_small_document(text)
    
    async def _detect_in_small_document(self, text: str) -> List[Dict]:
        """Process small documents without chunking"""
        findings = []
        
        # Regex-based detection
        regex_findings = self._detect_with_regex(text)
        findings.extend(regex_findings)
        
        # NLP-based detection (if spaCy model is available)
        if self.nlp:
            nlp_findings = self._detect_with_nlp(text)
            findings.extend(nlp_findings)
        
        # Claude AI-based detection for advanced analysis
        claude_findings = await self.claude_service.analyze_sensitive_data(text)
        findings.extend(claude_findings)
        
        # Remove duplicates and filter by confidence
        filtered_findings = self._filter_and_deduplicate(findings)
        
        return filtered_findings
    
    async def _detect_in_large_document(self, text: str) -> List[Dict]:
        """Process large documents with chunking"""
        # Split text into chunks
        chunks = self.text_chunker.chunk_text(text, preserve_structure=True)
        
        all_findings = []
        
        # Process each chunk
        for chunk in chunks:
            chunk_findings = []
            
            # Regex detection on chunk
            regex_findings = self._detect_with_regex(chunk['text'])
            # Adjust positions for chunk offset
            for finding in regex_findings:
                if finding.get('position_start') is not None:
                    finding['position_start'] += chunk['start_pos']
                if finding.get('position_end') is not None:
                    finding['position_end'] += chunk['start_pos']
                finding['page_number'] = chunk['page_number']
                finding['chunk_id'] = chunk['chunk_id']
            chunk_findings.extend(regex_findings)
            
            # NLP detection on chunk
            if self.nlp:
                nlp_findings = self._detect_with_nlp(chunk['text'])
                for finding in nlp_findings:
                    if finding.get('position_start') is not None:
                        finding['position_start'] += chunk['start_pos']
                    if finding.get('position_end') is not None:
                        finding['position_end'] += chunk['start_pos']
                    finding['page_number'] = chunk['page_number']
                    finding['chunk_id'] = chunk['chunk_id']
                chunk_findings.extend(nlp_findings)
            
            all_findings.extend(chunk_findings)
        
        # Claude AI analysis on chunks (if available)
        if self.claude_service.client:
            claude_findings = await self.claude_service.analyze_chunked_document(chunks)
            all_findings.extend(claude_findings)
        
        # Merge and deduplicate findings from all chunks
        merged_findings = self.text_chunker.merge_chunk_findings([all_findings])
        filtered_findings = self._filter_and_deduplicate(merged_findings)
        
        return filtered_findings
    
    def _detect_with_regex(self, text: str) -> List[Dict]:
        """Detect sensitive data using regex patterns"""
        findings = []
        
        for data_type, patterns in self.patterns.items():
            for pattern in patterns:
                matches = re.finditer(pattern, text, re.IGNORECASE)
                for match in matches:
                    # Calculate confidence based on pattern specificity
                    confidence = self._calculate_regex_confidence(data_type, match.group())
                    
                    if confidence >= self.confidence_threshold:
                        findings.append({
                            "data_type": data_type,
                            "content": match.group(),
                            "confidence": confidence,
                            "position_start": match.start(),
                            "position_end": match.end(),
                            "detection_method": "regex"
                        })
        
        return findings
    
    def _detect_with_nlp(self, text: str) -> List[Dict]:
        """Detect sensitive data using NLP/NER"""
        findings = []
        
        try:
            doc = self.nlp(text)
            
            for ent in doc.ents:
                data_type = self._map_entity_to_sensitive_type(ent.label_)
                if data_type:
                    confidence = self._calculate_nlp_confidence(ent)
                    
                    if confidence >= self.confidence_threshold:
                        findings.append({
                            "data_type": data_type,
                            "content": ent.text,
                            "confidence": confidence,
                            "position_start": ent.start_char,
                            "position_end": ent.end_char,
                            "detection_method": "nlp"
                        })
        except Exception as e:
            print(f"NLP detection error: {e}")
        
        return findings
    
    def _calculate_regex_confidence(self, data_type: str, content: str) -> float:
        """Calculate confidence score for regex matches"""
        base_confidence = 0.7
        
        # Adjust confidence based on data type and content characteristics
        if data_type == "cmnd" and len(content) == 9:
            return 0.9
        elif data_type == "cccd" and len(content) == 12:
            return 0.95
        elif data_type == "email" and "@" in content:
            return 0.95
        elif data_type == "phone" and (content.startswith("0") or content.startswith("+84")):
            return 0.9
        elif data_type == "tax_code" and len(content) in [10, 13]:
            return 0.85
        elif data_type == "api_key" and len(content) >= 20:
            return 0.95
        elif data_type == "password" and len(content) >= 8:
            return 0.9
        elif data_type == "session_token" and len(content) >= 20:
            return 0.9
        elif data_type in ["health_info", "political_religious", "ethnic_origin"]:
            return 0.85
        elif data_type in ["genetic_info", "biometric", "sexual_info"]:
            return 0.9
        elif data_type in ["criminal_record", "location_data"]:
            return 0.8
        
        return base_confidence
    
    def _calculate_nlp_confidence(self, entity) -> float:
        """Calculate confidence score for NLP entities"""
        # Use entity confidence if available, otherwise use default
        if hasattr(entity, 'confidence'):
            return entity.confidence
        
        # Default confidence based on entity type
        confidence_map = {
            "PERSON": 0.8,
            "ORG": 0.7,
            "GPE": 0.6,
            "MONEY": 0.8,
            "DATE": 0.7
        }
        
        return confidence_map.get(entity.label_, 0.6)
    
    def _map_entity_to_sensitive_type(self, entity_label: str) -> str:
        """Map NLP entity labels to sensitive data types"""
        mapping = {
            "PERSON": "personal_name",
            "ORG": "organization",
            "GPE": "location",
            "MONEY": "financial",
            "DATE": "date",
            "TIME": "date"
        }
        
        return mapping.get(entity_label)
    
    def _filter_and_deduplicate(self, findings: List[Dict]) -> List[Dict]:
        """Filter findings by confidence and remove duplicates"""
        # Sort by confidence (highest first)
        findings.sort(key=lambda x: x["confidence"], reverse=True)
        
        # Remove duplicates based on position overlap
        filtered = []
        for finding in findings:
            is_duplicate = False
            for existing in filtered:
                # Check for position overlap
                if (finding["position_start"] < existing["position_end"] and 
                    finding["position_end"] > existing["position_start"]):
                    # Keep the one with higher confidence
                    if finding["confidence"] > existing["confidence"]:
                        filtered.remove(existing)
                        break
                    else:
                        is_duplicate = True
                        break
            
            if not is_duplicate:
                filtered.append(finding)
        
        return filtered
    
    def get_sensitive_data_summary(self, findings: List[Dict]) -> Dict:
        """Generate summary statistics of sensitive data findings"""
        summary = {
            "total_findings": len(findings),
            "by_type": {},
            "high_confidence_count": 0,
            "risk_level": "low"
        }
        
        for finding in findings:
            data_type = finding["data_type"]
            summary["by_type"][data_type] = summary["by_type"].get(data_type, 0) + 1
            
            if finding["confidence"] >= 0.9:
                summary["high_confidence_count"] += 1
        
        # Determine risk level
        if summary["total_findings"] == 0:
            summary["risk_level"] = "none"
        elif summary["high_confidence_count"] >= 3:
            summary["risk_level"] = "high"
        elif summary["total_findings"] >= 5:
            summary["risk_level"] = "medium"
        
        return summary

import os
import base64
from typing import List, Dict, Optional
from pathlib import Path
import PyPDF2
from docx import Document as DocxDocument
import json

class DocumentViewer:
    def __init__(self):
        self.supported_formats = ['.pdf', '.docx']
    
    async def get_document_with_highlights(self, file_path: str, sensitive_findings: List[Dict]) -> Dict:
        """
        Get document content with sensitive data highlights
        
        Args:
            file_path: Path to the document file
            sensitive_findings: List of sensitive data findings with positions
            
        Returns:
            Dictionary with document content and highlight information
        """
        file_extension = Path(file_path).suffix.lower()
        
        if file_extension == '.pdf':
            return await self._process_pdf_with_highlights(file_path, sensitive_findings)
        elif file_extension == '.docx':
            return await self._process_docx_with_highlights(file_path, sensitive_findings)
        else:
            raise ValueError(f"Unsupported file format: {file_extension}")
    
    async def _process_pdf_with_highlights(self, file_path: str, sensitive_findings: List[Dict]) -> Dict:
        """Process PDF file and create highlight overlay"""
        try:
            # Extract text with page information
            pages_content = []
            page_highlights = {}
            
            with open(file_path, 'rb') as file:
                pdf_reader = PyPDF2.PdfReader(file)
                
                current_position = 0
                for page_num, page in enumerate(pdf_reader.pages, 1):
                    page_text = page.extract_text()
                    page_start = current_position
                    page_end = current_position + len(page_text)
                    
                    pages_content.append({
                        'page_number': page_num,
                        'text': page_text,
                        'start_position': page_start,
                        'end_position': page_end
                    })
                    
                    # Find highlights for this page
                    page_highlights[page_num] = self._get_highlights_for_page(
                        sensitive_findings, page_start, page_end, page_text
                    )
                    
                    current_position = page_end + 1  # +1 for page break
            
            # Convert PDF to base64 for frontend display
            with open(file_path, 'rb') as file:
                pdf_base64 = base64.b64encode(file.read()).decode('utf-8')
            
            return {
                'type': 'pdf',
                'content': pdf_base64,
                'pages': pages_content,
                'highlights': page_highlights,
                'total_pages': len(pages_content)
            }
            
        except Exception as e:
            raise Exception(f"Error processing PDF: {str(e)}")
    
    async def _process_docx_with_highlights(self, file_path: str, sensitive_findings: List[Dict]) -> Dict:
        """Process DOCX file and create highlight overlay"""
        try:
            doc = DocxDocument(file_path)
            
            # Extract paragraphs with position tracking
            paragraphs_content = []
            paragraph_highlights = {}
            
            current_position = 0
            for para_num, paragraph in enumerate(doc.paragraphs):
                para_text = paragraph.text
                para_start = current_position
                para_end = current_position + len(para_text)
                
                paragraphs_content.append({
                    'paragraph_number': para_num + 1,
                    'text': para_text,
                    'start_position': para_start,
                    'end_position': para_end
                })
                
                # Find highlights for this paragraph
                paragraph_highlights[para_num + 1] = self._get_highlights_for_page(
                    sensitive_findings, para_start, para_end, para_text
                )
                
                current_position = para_end + 1  # +1 for paragraph break
            
            return {
                'type': 'docx',
                'content': paragraphs_content,
                'highlights': paragraph_highlights,
                'total_paragraphs': len(paragraphs_content)
            }
            
        except Exception as e:
            raise Exception(f"Error processing DOCX: {str(e)}")
    
    def _get_highlights_for_page(self, sensitive_findings: List[Dict], page_start: int, 
                                page_end: int, page_text: str) -> List[Dict]:
        """Get highlight information for a specific page/section"""
        highlights = []
        
        for finding in sensitive_findings:
            finding_start = finding.get('position_start')
            finding_end = finding.get('position_end')
            
            if finding_start is None or finding_end is None:
                # If no position info, try to find in page text
                content = finding.get('content', '')
                if content and content in page_text:
                    local_start = page_text.find(content)
                    if local_start != -1:
                        highlights.append({
                            'start': local_start,
                            'end': local_start + len(content),
                            'content': content,
                            'data_type': finding.get('data_type', 'unknown'),
                            'confidence': finding.get('confidence', 0.5),
                            'risk_level': self._get_risk_level(finding.get('data_type', ''))
                        })
                continue
            
            # Check if finding overlaps with this page
            if finding_start < page_end and finding_end > page_start:
                # Calculate local position within page
                local_start = max(0, finding_start - page_start)
                local_end = min(len(page_text), finding_end - page_start)
                
                highlights.append({
                    'start': local_start,
                    'end': local_end,
                    'content': finding.get('content', ''),
                    'data_type': finding.get('data_type', 'unknown'),
                    'confidence': finding.get('confidence', 0.5),
                    'risk_level': self._get_risk_level(finding.get('data_type', ''))
                })
        
        return highlights
    
    def _get_risk_level(self, data_type: str) -> str:
        """Get risk level for data type based on new classification"""
        critical_types = ['secret_key', 'api_key', 'access_token', 'session_token', 'password']
        high_types = ['bank_account', 'salary_bonus', 'card_number', 'cmnd', 'cccd', 'passport']
        medium_types = ['phone', 'driving_license', 'license_plate', 'personal_tax_code', 'social_insurance', 'health_insurance']
        low_types = ['organization_tax_code']
        
        if data_type in critical_types:
            return 'critical'
        elif data_type in high_types:
            return 'high'
        elif data_type in medium_types:
            return 'medium'
        else:
            return 'low'
    
    def create_highlight_overlay(self, highlights: List[Dict]) -> str:
        """Create CSS/HTML overlay for highlights"""
        css_rules = []
        
        for i, highlight in enumerate(highlights):
            risk_level = highlight['risk_level']
            
            # Define colors based on risk level
            colors = {
                'critical': '#ff4444',  # Red
                'high': '#ff8800',      # Orange
                'medium': '#ffdd00',    # Yellow
                'low': '#88dd88'        # Light green
            }
            
            color = colors.get(risk_level, '#ffdd00')
            
            css_rules.append(f"""
                .highlight-{i} {{
                    background-color: {color};
                    opacity: 0.7;
                    border-radius: 2px;
                    padding: 1px 2px;
                    position: relative;
                }}
                
                .highlight-{i}:hover {{
                    opacity: 1;
                }}
                
                .highlight-{i}::after {{
                    content: "{highlight['data_type']} ({highlight['confidence']:.0%})";
                    position: absolute;
                    bottom: 100%;
                    left: 50%;
                    transform: translateX(-50%);
                    background: rgba(0,0,0,0.8);
                    color: white;
                    padding: 4px 8px;
                    border-radius: 4px;
                    font-size: 12px;
                    white-space: nowrap;
                    opacity: 0;
                    pointer-events: none;
                    transition: opacity 0.3s;
                    z-index: 1000;
                }}
                
                .highlight-{i}:hover::after {{
                    opacity: 1;
                }}
            """)
        
        return '\n'.join(css_rules)
    
    def apply_highlights_to_text(self, text: str, highlights: List[Dict]) -> str:
        """Apply HTML highlights to text"""
        if not highlights:
            return text
        
        # Sort highlights by start position (reverse order for proper insertion)
        sorted_highlights = sorted(highlights, key=lambda x: x['start'], reverse=True)
        
        result_text = text
        
        for i, highlight in enumerate(sorted_highlights):
            start = highlight['start']
            end = highlight['end']
            
            if start < len(result_text) and end <= len(result_text):
                # Insert highlight tags
                highlighted_content = result_text[start:end]
                highlight_html = f'<span class="highlight-{i}" data-type="{highlight["data_type"]}" data-confidence="{highlight["confidence"]}">{highlighted_content}</span>'
                
                result_text = result_text[:start] + highlight_html + result_text[end:]
        
        return result_text

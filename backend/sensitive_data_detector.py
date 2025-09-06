import re
from typing import List, Dict, Tuple
import os
import asyncio
import logging
from claude_service import ClaudeService
from text_chunker import TextChunker

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class SensitiveDataDetector:
    def __init__(self):
        # Initialize Claude service for AI detection
        self.claude_service = ClaudeService()
        
        # Initialize text chunker for large documents - optimized for 10k words
        self.text_chunker = TextChunker(max_chunk_size=50000, overlap_size=1000)
        
        # Confidence thresholds for different detection methods
        self.confidence_threshold = float(os.getenv("CONFIDENCE_THRESHOLD", "0.8"))
    
    async def detect_sensitive_data(self, text: str) -> List[Dict]:
        """
        Detect sensitive data in text using Claude AI only
        Supports chunking for large documents
        Returns list of findings with type, content, confidence, and position
        """
        logger.info(f"Starting sensitive data detection for text : {text}")
        
        # Check if text needs chunking - increased threshold for larger processing
        if len(text) > 50000:
            return await self._detect_in_large_document(text)
        else:
            return await self._detect_in_small_document(text)
    
    async def _detect_in_small_document(self, text: str) -> List[Dict]:
        """Process small documents without chunking"""
        logger.info("Processing small document with Claude AI")
        print(f"[CONSOLE] Starting Claude AI analysis for document ({len(text)} chars, ~{len(text.split())} words)")
        print(f"[CONSOLE] Optimized processing: can handle up to 10k words per API call")
        
        try:
            print(f"[CONSOLE] Calling Claude API for sensitive data analysis...")
            findings = await self.claude_service.analyze_sensitive_data(text)
            print(f"[CONSOLE] Claude API returned {len(findings)} findings")
            
            # Filter by confidence threshold
            filtered_findings = [
                finding for finding in findings 
                if finding.get('confidence', 0) >= self.confidence_threshold
            ]
            
            logger.info(f"Found {len(filtered_findings)} high-confidence findings out of {len(findings)} total")
            print(f"[CONSOLE] Filtered to {len(filtered_findings)} high-confidence findings (threshold: {self.confidence_threshold})")
            
            # Log findings details to console
            for i, finding in enumerate(filtered_findings):
                print(f"[CONSOLE] Finding {i+1}: {finding.get('data_type', 'Unknown')} - Confidence: {finding.get('confidence', 0):.2f}")
            
            return filtered_findings
            
        except Exception as e:
            logger.error(f"Error in Claude AI detection: {str(e)}")
            print(f"[CONSOLE] ERROR in Claude AI detection: {str(e)}")
            return []
    
    async def _detect_in_large_document(self, text: str) -> List[Dict]:
        """Process large documents with chunking"""
        logger.info(f"Processing large document with chunking. Text length: {len(text)}")
        print(f"[CONSOLE] Processing large document with chunking ({len(text)} chars)")
        
        # Split text into chunks
        chunks = self.text_chunker.chunk_text(text)
        logger.info(f"Split document into {len(chunks)} chunks")
        print(f"[CONSOLE] Document split into {len(chunks)} chunks for processing")
        
        all_findings = []
        
        # Process each chunk
        for i, chunk in enumerate(chunks):
            logger.info(f"Processing chunk {i+1}/{len(chunks)} (length: {len(chunk)})")
            print(f"[CONSOLE] Processing chunk {i+1}/{len(chunks)} ({len(chunk)} chars)")
            
            try:
                chunk_info = {
                    'chunk_index': i,
                    'chunk_start': sum(len(chunks[j]) for j in range(i)),
                    'chunk_length': len(chunk)
                }
                
                print(f"[CONSOLE] Calling Claude API for chunk {i+1}...")
                findings = await self.claude_service.analyze_sensitive_data(chunk, chunk_info)
                print(f"[CONSOLE] Claude API returned {len(findings)} findings for chunk {i+1}")
                
                # Filter by confidence threshold
                filtered_findings = [
                    finding for finding in findings 
                    if finding.get('confidence', 0) >= self.confidence_threshold
                ]
                
                all_findings.extend(filtered_findings)
                logger.info(f"Chunk {i+1} processed: {len(filtered_findings)} findings added")
                print(f"[CONSOLE] Chunk {i+1} completed: {len(filtered_findings)} high-confidence findings")
                
            except Exception as e:
                logger.error(f"Error processing chunk {i+1}: {str(e)}")
                print(f"[CONSOLE] ERROR processing chunk {i+1}: {str(e)}")
                continue
        
        logger.info(f"Large document processing completed. Total findings: {len(all_findings)}")
        print(f"[CONSOLE] Large document processing completed. Total findings: {len(all_findings)}")
        
        # Log summary of all findings
        if all_findings:
            print(f"[CONSOLE] === SENSITIVE DATA DETECTION SUMMARY ===")
            for i, finding in enumerate(all_findings):
                print(f"[CONSOLE] Finding {i+1}: {finding.get('data_type', 'Unknown')} - Confidence: {finding.get('confidence', 0):.2f}")
        
        return all_findings
    
    def _filter_by_confidence(self, findings: List[Dict]) -> List[Dict]:
        """Filter findings by confidence threshold"""
        filtered = [f for f in findings if f.get('confidence', 0) >= self.confidence_threshold]
        
        logger.info(f"Confidence filtering: {len(findings)} -> {len(filtered)} (threshold: {self.confidence_threshold})")
        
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
        
        logger.info(f"Detection summary: {summary}")
        
        return summary

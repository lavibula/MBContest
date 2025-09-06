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
        
        # Initialize text chunker for large documents
        self.text_chunker = TextChunker(max_chunk_size=3000, overlap_size=200)
        
        # Confidence thresholds for different detection methods
        self.confidence_threshold = float(os.getenv("CONFIDENCE_THRESHOLD", "0.8"))
    
    async def detect_sensitive_data(self, text: str) -> List[Dict]:
        """
        Detect sensitive data in text using Claude AI only
        Supports chunking for large documents
        Returns list of findings with type, content, confidence, and position
        """
        logger.info(f"Starting sensitive data detection for text of length: {len(text)}")
        
        # Check if text needs chunking
        if len(text) > 3000:
            return await self._detect_in_large_document(text)
        else:
            return await self._detect_in_small_document(text)
    
    async def _detect_in_small_document(self, text: str) -> List[Dict]:
        """Process small documents without chunking"""
        logger.info("Processing small document with Claude AI")
        
        # Claude AI-based detection for advanced analysis
        claude_findings = await self.claude_service.analyze_sensitive_data(text)
        
        logger.info(f"Claude AI found {len(claude_findings)} potential sensitive data items")
        for i, finding in enumerate(claude_findings):
            logger.info(f"Finding {i+1}: Type={finding.get('data_type')}, Content={finding.get('content')[:50]}..., Confidence={finding.get('confidence')}")
        
        # Filter by confidence
        filtered_findings = self._filter_by_confidence(claude_findings)
        
        logger.info(f"After confidence filtering: {len(filtered_findings)} findings remain")
        
        return filtered_findings
    
    async def _detect_in_large_document(self, text: str) -> List[Dict]:
        """Process large documents with chunking"""
        logger.info("Processing large document with chunking")
        
        # Split text into chunks
        chunks = self.text_chunker.chunk_text(text, preserve_structure=True)
        logger.info(f"Document split into {len(chunks)} chunks")
        
        all_findings = []
        
        # Claude AI analysis on chunks (if available)
        if self.claude_service.client:
            logger.info("Starting Claude AI analysis on chunks")
            claude_findings = await self.claude_service.analyze_chunked_document(chunks)
            
            logger.info(f"Claude AI found {len(claude_findings)} potential sensitive data items across all chunks")
            for i, finding in enumerate(claude_findings):
                logger.info(f"Chunk Finding {i+1}: Type={finding.get('data_type')}, Content={finding.get('content')[:50]}..., Confidence={finding.get('confidence')}")
            
            all_findings.extend(claude_findings)
        else:
            logger.warning("Claude AI client not available")
        
        # Merge and deduplicate findings from all chunks
        merged_findings = self.text_chunker.merge_chunk_findings([all_findings])
        filtered_findings = self._filter_by_confidence(merged_findings)
        
        logger.info(f"After merging and filtering: {len(filtered_findings)} findings remain")
        
        return filtered_findings
    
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

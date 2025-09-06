import re
from typing import List, Dict, Tuple
import math

class TextChunker:
    def __init__(self, max_chunk_size: int = 50000, overlap_size: int = 1000):
        """
        Initialize text chunker for processing large documents
        Optimized for larger chunks to reduce API calls and improve performance
        
        Args:
            max_chunk_size: Maximum characters per chunk (increased to ~10k words)
            overlap_size: Number of characters to overlap between chunks
        """
        self.max_chunk_size = max_chunk_size
        self.overlap_size = overlap_size
        # Estimate: ~5 characters per word on average
        self.estimated_words_per_chunk = max_chunk_size // 5
    
    def chunk_text(self, text: str, preserve_structure: bool = True) -> List[Dict]:
        """
        Split text into manageable chunks for AI processing
        
        Args:
            text: Input text to chunk
            preserve_structure: Whether to preserve paragraph/sentence boundaries
            
        Returns:
            List of chunk dictionaries with text, start_pos, end_pos, chunk_id
        """
        if len(text) <= self.max_chunk_size:
            return [{
                'chunk_id': 0,
                'text': text,
                'start_pos': 0,
                'end_pos': len(text),
                'page_number': 1,
                'word_count': len(text.split())
            }]
        
        chunks = []
        
        if preserve_structure:
            chunks = self._chunk_by_structure(text)
        else:
            chunks = self._chunk_by_size(text)
        
        return chunks
    
    def _chunk_by_structure(self, text: str) -> List[Dict]:
        """Chunk text preserving paragraph and sentence boundaries"""
        chunks = []
        
        # Split by paragraphs first
        paragraphs = re.split(r'\n\s*\n', text)
        
        current_chunk = ""
        current_start = 0
        chunk_id = 0
        
        for paragraph in paragraphs:
            paragraph = paragraph.strip()
            if not paragraph:
                continue
            
            # If adding this paragraph would exceed chunk size
            if len(current_chunk) + len(paragraph) > self.max_chunk_size and current_chunk:
                # Save current chunk
                chunks.append({
                    'chunk_id': chunk_id,
                    'text': current_chunk.strip(),
                    'start_pos': current_start,
                    'end_pos': current_start + len(current_chunk),
                    'page_number': self._estimate_page_number(current_start, text),
                    'word_count': len(current_chunk.split())
                })
                
                # Start new chunk with overlap
                overlap_text = self._get_overlap_text(current_chunk)
                current_chunk = overlap_text + paragraph
                current_start = current_start + len(current_chunk) - len(overlap_text) - len(paragraph)
                chunk_id += 1
            else:
                # Add paragraph to current chunk
                if current_chunk:
                    current_chunk += "\n\n" + paragraph
                else:
                    current_chunk = paragraph
        
        # Add final chunk
        if current_chunk.strip():
            chunks.append({
                'chunk_id': chunk_id,
                'text': current_chunk.strip(),
                'start_pos': current_start,
                'end_pos': current_start + len(current_chunk),
                'page_number': self._estimate_page_number(current_start, text),
                'word_count': len(current_chunk.split())
            })
        
        return chunks
    
    def _chunk_by_size(self, text: str) -> List[Dict]:
        """Simple size-based chunking with overlap"""
        chunks = []
        chunk_id = 0
        
        start = 0
        while start < len(text):
            end = min(start + self.max_chunk_size, len(text))
            
            # Try to break at sentence boundary
            if end < len(text):
                # Look for sentence endings within last 200 characters
                search_start = max(end - 200, start)
                sentence_end = self._find_sentence_boundary(text, search_start, end)
                if sentence_end > start:
                    end = sentence_end
            
            chunk_text = text[start:end]
            
            chunks.append({
                'chunk_id': chunk_id,
                'text': chunk_text,
                'start_pos': start,
                'end_pos': end,
                'page_number': self._estimate_page_number(start, text)
            })
            
            # Move start position with overlap
            start = max(start + self.max_chunk_size - self.overlap_size, end)
            chunk_id += 1
        
        return chunks
    
    def _get_overlap_text(self, text: str) -> str:
        """Get overlap text from end of current chunk"""
        if len(text) <= self.overlap_size:
            return text
        
        # Try to get overlap at sentence boundary
        overlap_start = len(text) - self.overlap_size
        sentence_start = self._find_sentence_start(text, overlap_start)
        
        if sentence_start > overlap_start - 100:  # If sentence start is reasonable
            return text[sentence_start:]
        else:
            return text[-self.overlap_size:]
    
    def _find_sentence_boundary(self, text: str, start: int, end: int) -> int:
        """Find the best sentence boundary within range"""
        sentence_endings = ['.', '!', '?', '。', '！', '？']  # Include Vietnamese punctuation
        
        best_pos = end
        for i in range(end - 1, start - 1, -1):
            if text[i] in sentence_endings:
                # Check if next character is whitespace or end of text
                if i + 1 >= len(text) or text[i + 1].isspace():
                    best_pos = i + 1
                    break
        
        return best_pos
    
    def _find_sentence_start(self, text: str, pos: int) -> int:
        """Find sentence start before given position"""
        sentence_endings = ['.', '!', '?', '。', '！', '？']
        
        for i in range(pos, -1, -1):
            if text[i] in sentence_endings and i + 1 < len(text) and text[i + 1].isspace():
                return i + 2  # Start after the space
        
        return 0
    
    def _estimate_page_number(self, position: int, full_text: str) -> int:
        """Estimate page number based on character position"""
        # Assume average 2000 characters per page
        chars_per_page = 2000
        return max(1, math.ceil(position / chars_per_page))
    
    def merge_chunk_findings(self, chunk_findings: List[List[Dict]]) -> List[Dict]:
        """
        Merge findings from multiple chunks, adjusting positions
        
        Args:
            chunk_findings: List of findings for each chunk
            
        Returns:
            Merged list of findings with corrected positions
        """
        merged_findings = []
        
        for chunk_idx, findings in enumerate(chunk_findings):
            for finding in findings:
                # Adjust position based on chunk start position
                if 'position_start' in finding and finding['position_start'] is not None:
                    # Note: This requires chunk info to be passed along
                    # For now, we'll keep relative positions and add chunk info
                    finding['chunk_id'] = chunk_idx
                
                merged_findings.append(finding)
        
        # Remove duplicates that might occur at chunk boundaries
        return self._deduplicate_findings(merged_findings)
    
    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        """Remove duplicate findings that occur at chunk boundaries"""
        if not findings:
            return findings
        
        # Sort by content and confidence
        findings.sort(key=lambda x: (x.get('content', ''), -x.get('confidence', 0)))
        
        deduplicated = []
        seen_content = set()
        
        for finding in findings:
            content = finding.get('content', '').strip().lower()
            
            # Skip if we've seen very similar content
            is_duplicate = False
            for seen in seen_content:
                if self._is_similar_content(content, seen):
                    is_duplicate = True
                    break
            
            if not is_duplicate:
                deduplicated.append(finding)
                seen_content.add(content)
        
        return deduplicated
    
    def _is_similar_content(self, content1: str, content2: str, threshold: float = 0.8) -> bool:
        """Check if two content strings are similar enough to be considered duplicates"""
        if not content1 or not content2:
            return False
        
        # Simple similarity check based on common characters
        shorter = min(len(content1), len(content2))
        longer = max(len(content1), len(content2))
        
        if shorter == 0:
            return False
        
        # If length difference is too large, not similar
        if longer / shorter > 2:
            return False
        
        # Check character overlap
        common_chars = sum(1 for c in content1 if c in content2)
        similarity = common_chars / longer
        
        return similarity >= threshold

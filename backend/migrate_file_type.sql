-- Migration script to fix file_type column length issue
-- This addresses the error: "value too long for type character varying(50)"
-- for DOCX files with long MIME types

-- Alter the file_type column to accommodate longer MIME types
ALTER TABLE documents ALTER COLUMN file_type TYPE VARCHAR(100);

-- Verify the change
\d documents;

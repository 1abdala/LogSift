-- V2: reject re-uploads of an identical file (see DEBUGGING.md, bug #2).
-- Re-uploading the same file stored every event twice, and the detection rules then
-- counted the duplicates (a slow attack below the threshold became a false alert).
--
-- SHA-256 of the file content, as 64 hex characters. The UNIQUE constraint is the real
-- guard: even two identical uploads at the same moment cannot both be stored.
-- NULL is allowed (and not considered equal to other NULLs by a unique index), which
-- lets a FAILED job clear its hash so the same file can be retried.
ALTER TABLE ingestion_jobs
    ADD COLUMN content_sha256 CHAR(64) NULL AFTER source_type,
    ADD CONSTRAINT uk_jobs_content_sha256 UNIQUE (content_sha256);

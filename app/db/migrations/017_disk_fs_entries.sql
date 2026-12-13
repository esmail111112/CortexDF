-- =============================================================================
-- CortexDF -- Migration 017: filesystem listing for non-NTFS volumes (ext2/3/4)
--
-- Disk analysis originally understood NTFS only ($MFT / Prefetch / Registry).
-- A Linux disk image (ext2/3/4) now gets a file listing with timestamps: one
-- row per live directory entry reached by walking the directory tree from the
-- root. Kept in its own table rather than Disk_MFT_Entries: the columns differ
-- (inode, mode, uid/gid, symlink target, four ext timestamps), and the timeline
-- / IOC / correlation pipeline -- which reads Disk_MFT_Entries -- is not
-- changed by this migration.
-- Timestamps are canonical ISO-8601 UTC ("...Z"), like every other table.
-- =============================================================================

CREATE TABLE IF NOT EXISTS Disk_Fs_Entries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id     INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id          INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    partition_index INTEGER NOT NULL DEFAULT 0,
    filesystem      TEXT,                     -- 'ext4' / 'ext3' / 'ext2'
    inode           INTEGER,
    parent_inode    INTEGER,
    file_name       TEXT,
    full_path       TEXT,                     -- '/etc/passwd'
    file_type       TEXT,                     -- file / dir / symlink / char / block / fifo / socket / unknown
    size_bytes      INTEGER,
    mode            TEXT,                     -- ls-style, e.g. '-rwxr-xr-x'
    uid             INTEGER,
    gid             INTEGER,
    link_target     TEXT,                     -- symlinks only
    modified        TEXT,                     -- i_mtime
    accessed        TEXT,                     -- i_atime
    changed         TEXT,                     -- i_ctime (inode change)
    created         TEXT,                     -- i_crtime (ext4 with 256-byte inodes only)
    deleted         TEXT                      -- i_dtime, normally NULL for a live entry
);
CREATE INDEX IF NOT EXISTS idx_disk_fs_evidence ON Disk_Fs_Entries (evidence_id);
CREATE INDEX IF NOT EXISTS idx_disk_fs_run ON Disk_Fs_Entries (run_id);
CREATE INDEX IF NOT EXISTS idx_disk_fs_name ON Disk_Fs_Entries (file_name);

-- Internal staging transaction after broker authentication. Never bind identities from request bodies.
-- Only the verifier may supply the manifest digest and monotonic version.
CREATE TABLE IF NOT EXISTS approvals(
 version INTEGER PRIMARY KEY CHECK(version>0 AND typeof(version)='integer'),
 digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*'),
 author TEXT NOT NULL, reviewer TEXT NOT NULL CHECK(author<>reviewer),
 approved_at INTEGER NOT NULL CHECK(approved_at>0)
);
CREATE TRIGGER IF NOT EXISTS approve_gate BEFORE INSERT ON approvals
BEGIN
 SELECT CASE WHEN NEW.version<=COALESCE((SELECT MAX(version) FROM approvals),0)
 OR NEW.approved_at<COALESCE((SELECT MAX(approved_at) FROM approvals),0)
 OR NOT EXISTS(SELECT 1 FROM admins WHERE principal=NEW.author AND role='analyst' AND active=1)
 OR NOT EXISTS(SELECT 1 FROM admins WHERE principal=NEW.reviewer AND role='approver' AND active=1)
 THEN RAISE(ABORT,'approval denied') END;
END;
CREATE TRIGGER IF NOT EXISTS immutable_approval BEFORE UPDATE ON approvals
BEGIN SELECT RAISE(ABORT,'approval immutable'); END;
CREATE TRIGGER IF NOT EXISTS retain_high_water BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT,'approval retained'); END;

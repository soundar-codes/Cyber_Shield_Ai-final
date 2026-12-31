-- Private staging only. Principal is a random broker-issued administrative reference.
CREATE TABLE IF NOT EXISTS admins(
 principal TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('owner','analyst','approver','support')),
 active INTEGER NOT NULL CHECK(active IN(0,1))
);
CREATE TABLE IF NOT EXISTS used_ticket(nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS quota(bucket INTEGER PRIMARY KEY, hits INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
 seq INTEGER PRIMARY KEY, day INTEGER NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','analyst','approver','support')),
 action TEXT NOT NULL CHECK(action='status.read')
);

from pathlib import Path
import sqlite3,tempfile
with tempfile.TemporaryDirectory() as d:
 db=sqlite3.connect(d+'/stage',isolation_level=None)
 for f in ['lab','approval']:db.executescript(Path('infra/serverless/'+f+'.sql').read_text())
 db.executescript("INSERT INTO admins VALUES ('a','analyst',1),('b','approver',1)")
 other=sqlite3.connect(d+'/stage',isolation_level=None)
 def deny(stmt,args=()):
    try:other.execute(stmt,args)
    except sqlite3.IntegrityError:return
    raise AssertionError('unexpected approval')
 insert='INSERT INTO approvals VALUES(?,?,?,?,?)'
 digest='d'*64
 db.execute(insert,(2,digest,'a','b',10))
 for row in [(1,digest,'a','b',11),(2,digest,'a','b',11),(3,digest,'b','a',11),(3,digest,'a','a',11),(3,digest,'a','b',9),(3,'bad','a','b',11)]:
    deny(insert,row)
 deny('DELETE FROM approvals')
 deny('UPDATE approvals SET version=4')
 db.execute("UPDATE admins SET active=0 WHERE principal='b'")
 deny(insert,(3,digest,'a','b',11))
 assert other.execute('SELECT max(version) FROM approvals').fetchone()==(2,)
 other.close()
 db.close()
print('Staging dual-role approval, revocation and rollback constraints passed')

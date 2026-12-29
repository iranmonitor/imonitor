"""Exercise real init/serve, SQLite migration, an old session and clean shutdown.
Only run inside a disposable Linux VM with no external interfaces.
"""
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

if os.getenv('IMONITOR_ACCEPT_DISPOSABLE') != '1' or set(os.listdir('/sys/class/net')) - {'lo','dummy0'}:
    sys.exit('An isolated, disposable Linux guest is required.')

old, new = (str(Path(arg).resolve()) for arg in sys.argv[1:])
addr = '127.0.0.1:16453'

def send(path, cookie=None, data=None):
    connection = http.client.HTTPConnection(addr,timeout=12)
    try:
        headers = {'Content-Type':'application/json'}
        if cookie:
            headers['Cookie']='im_admin_session='+cookie
        connection.request('POST' if data else 'GET',path,data,headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()

with tempfile.TemporaryDirectory() as base:
    root=Path(base)
    db=root/'node.db'
    common=['--db',str(db),'--data-dir',base,'--listen',addr]
    original=json.loads(subprocess.check_output([old,'init',*common,'--username','operator']))
    cookie=secrets.token_hex(24)
    secret=secrets.token_hex(32)
    tunnel=json.dumps(dict(id='observe',kind='tunnel',protocol='esp',interface='lab0',
         auto_create_interface=False,esp_watchdog=False,tunnel_key=secret,outer_remote='192.0.2.2',
         local_outer='192.0.2.1',inner_local_cidr='10.201.0.1/30',inner_probe='10.201.0.2'))
    conn=sqlite3.connect(db)
    now=int(time.time())
    with conn:
        conn.execute('DELETE FROM checks')
        conn.execute('INSERT INTO admin_sessions VALUES (?,1,?,?)',(cookie,now+86400,now))
        conn.execute("INSERT INTO checks(check_id,label,kind,enabled,public_visible,check_json,created_at_unix,updated_at_unix) VALUES ('observe','ESP Pair','tunnel',0,0,?,?,?)",(tunnel,now,now))
        conn.execute("INSERT INTO snapshots(created_at_unix,overall_status,system_json,results_json,summary_json) VALUES (?,'up','{}','[]','{}')",(now-120,))
        password_hash=conn.execute('SELECT password_hash FROM admin_users').fetchone()[0]
    with sqlite3.connect(root/'before.db') as before:
        conn.backup(before)
    conn.close()
    for attempt in range(2):
        process=subprocess.Popen([new,'serve',*common],stdout=subprocess.DEVNULL)
        try:
            for _ in range(250):
                if process.poll() is not None:
                    raise RuntimeError('Startup failed')
                try:
                    if send('/api/v1/openapi.json')[0]==200: break
                except OSError: pass
                time.sleep(.1)
            else: raise RuntimeError('No HTTP service')
            assert send('/api/v1/auth/me')[0]==401
            assert send('/api/v1/auth/me',cookie)[0]==200
            status,body=send('/api/v1/tunnels/observe',cookie)
            assert status==200 and secret.encode() not in body
            status,body=send('/admin/tunnels?lang=en',cookie)
            assert status==200 and secret.encode() not in body
            login=json.dumps(dict(username='operator',password=original['password']))
            assert send('/api/v1/auth/login',data=login)[0]==200
            conn=sqlite3.connect(db)
            assert conn.execute('PRAGMA integrity_check').fetchone()==('ok',)
            assert conn.execute('SELECT password_hash FROM admin_users').fetchone()==(password_hash,)
            assert conn.execute('SELECT check_json,enabled FROM checks').fetchall()==[(tunnel,0)]
            assert conn.execute('SELECT count(*) FROM snapshots WHERE created_at_unix=?',(now-120,)).fetchone()==(1,)
            assert conn.execute('SELECT count(*) FROM admin_sessions WHERE token=?',(cookie,)).fetchone()==(0,)
            assert stat.S_IMODE(db.stat().st_mode)==0o600
            conn.close()
        finally:
            if process.poll() is None: process.terminate()
            try: result=process.wait(timeout=18)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        assert result==0
        print('PASS startup',attempt+1,'migration, integrity, login, cookie, disabled ESP, history, redaction, permissions and SIGTERM',flush=True)
    with sqlite3.connect(root/'before.db') as backup:
        assert backup.execute("SELECT check_json FROM checks").fetchone()==(tunnel,)
        assert backup.execute("PRAGMA integrity_check").fetchone()==('ok',)
    print('PASS original SQLite backup intact',flush=True)

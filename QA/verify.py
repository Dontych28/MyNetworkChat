"""Independent Windows functional check, isolated IPv4 loopback only; no third-party packages."""
import ctypes as C, ctypes.wintypes as W, hashlib, json, os, queue, socket, statistics, subprocess as S, sys, threading, time
from pathlib import Path
root = Path(__file__).resolve().parents[1]
out = root / 'QA/evidence'
out.mkdir(parents=True, exist_ok=True)
exe = root / 'x64/Release/MyNetworkChat.exe'
group = sys.argv[1] if len(sys.argv)>1 else 'functional'
port = 49500
a = '127.0.0.21'
ips = ['127.0.0.'+str(i) for i in [22,23,24]]
start = time.monotonic()
events, procs = [], []
def say(s):
    events.append(f'{time.monotonic()-start:07.3f} {s}')
    print(events[-1], flush=True)
def exact(ok, reason):
    if not ok: raise AssertionError(reason)
class Chat:
    def __init__(self, myip, target, uid, nick):
        self.uid, self.nick = uid, nick
        self.p = S.Popen([str(exe), '--local','--bind',myip,'--broadcast',target],
                         stdin=S.PIPE, stdout=S.PIPE, stderr=S.STDOUT, creationflags=S.CREATE_NO_WINDOW)
        procs.append(self)
        self.buf = bytearray()
        self.lock=threading.Lock()
        def drain():
            while True:
                b = self.p.stdout.read1(8192)
                if not b: break
                with self.lock: self.buf.extend(b)
        threading.Thread(target=drain, daemon=True).start()
        self.cmd(uid);self.cmd(nick)
    def cmd(self, line):
        self.p.stdin.write((line+'\n').encode()); self.p.stdin.flush()
    def mark(self):
        with self.lock: return len(self.buf)
    def after(self, mark):
        with self.lock: return bytes(self.buf[mark:]).decode('utf8',errors='replace')
    def has(self, mark, token, timeout=5):
        until=time.monotonic()+timeout
        while time.monotonic()<until:
            if token in self.after(mark): return
            time.sleep(.02)
        raise AssertionError(f'not seen {token[:60]!r} after mark: {self.after(mark)[-450:]!r}')
    def exit(self):
        t=time.monotonic(); self.cmd('/exit');rc=self.p.wait(timeout=8)
        exact(rc==0,f'exit={rc}');return round(time.monotonic()-t,3)
def sock(kind,ip=None):
    s=socket.socket(socket.AF_INET,kind);s.settimeout(8)
    if ip: s.bind((ip,port))
    return s
def wire(kind,uid,nick,payload='',lf=False):
    return (f'ITTOP|1|{kind}|{uid}|{nick}|{payload}'+('\n' if lf else '')).encode()
def inbound(host,text,num='1206',name='Misha'):
    with socket.create_connection((host,port),2) as con:
        con.sendall(wire('MSG',num,name,text,True))
        return con.makefile('rb').readline(32768)
def metrics(pid):
    ps = f'$p=Get-Process -Id {int(pid)}; Write-Output "$($p.HandleCount) $($p.Threads.Count) $($p.PrivateMemorySize64) $($p.WorkingSet64)"'
    return dict(zip(('handles','threads','private_bytes','working_set'), map(int,S.check_output(['powershell.exe','-NoProfile','-NonInteractive','-Command',ps],creationflags=S.CREATE_NO_WINDOW).split())))
report=dict(run=group, utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
try:
    if group=='functional':
        ids=['1206','1207','1208'];names=['Misha','Nazar','Artem']
        udp=[sock(socket.SOCK_DGRAM,ip) for ip in ips]
        A=Chat(a,ips[0],'1205','Oleg')
        hello=[]; times=[]
        for i in range(3):
            pkt,fromaddr=udp[0].recvfrom(32768)
            exact(pkt==wire('HELLO','1205','Oleg'),f'HELLO {pkt!r}')
            exact(fromaddr[0]==a,f'HELLO source {fromaddr}')
            times.append(time.monotonic());hello.append(pkt.decode())
            say(f'UDP {fromaddr[0]}:{fromaddr[1]} -> {ips[0]}:{port}  {pkt.decode()}')
        gaps=[round(y-x,3) for x,y in zip(times,times[1:])];exact(all(2.5<t<3.6 for t in gaps),f'HELLO repetition {gaps}')
        report['beacon_intervals_s']=gaps
        def beacon(i,typ):
            udp[i].sendto(wire(typ,ids[i],names[i]),(a,port))
        for i in range(3): beacon(i,'HELLO')
        time.sleep(.25); m=A.mark();A.cmd('/list')
        for uid,ip in zip(ids,ips): A.has(m,uid);A.has(m,ip)
        say('Three loopback peers in /list:\n'+A.after(m).strip())
        report['simulated_peers']=dict(zip(ids,ips))
        for i in range(3):
            with sock(socket.SOCK_STREAM,ips[i]) as server:
                server.listen(1);m=A.mark();phrase='Привет | '+names[i]
                A.cmd('/msg '+ids[i]+' '+phrase)
                con,addr=server.accept()
                with con:
                    got=con.makefile('rb').readline(32768)
                    exact(got==wire('MSG','1205','Oleg',phrase,True),'outbound wrong')
                    ack=wire('ACK',ids[i],names[i],'',True);con.sendall(ack)
                say(f'TCP received {got.decode().strip()}  ; sent {ack.decode().strip()}')
        for i in range(3):
            text='Из аудитории (локальная модель) '+names[i]
            mark=A.mark();ans=inbound(a,text,ids[i],names[i])
            exact(ans==wire('ACK','1205','Oleg','',True),f'ACK {ans!r}');A.has(mark,text)
        beacon(2,'BYE');time.sleep(.4);m=A.mark();A.cmd('/list');A.has(m,ids[0]);A.has(m,ids[1]);time.sleep(.12)
        exact(ids[2] not in A.after(m),f'BYE not removed {A.after(m)}');say('BYE removed 1208; others remain.')
        time.sleep(11.25);m=A.mark();A.cmd('/list');time.sleep(.25)
        current=A.after(m);exact(current.strip() and all(uid not in current for uid in ids),f'expiry {current!r}')
        say('After silence > 10 s: '+current.strip())
        report['exit_s']=A.exit()
        bye=False;udp[0].settimeout(.5)
        try:
            while not bye:
                pkt,_=udp[0].recvfrom(32768);bye=(pkt==wire('BYE','1205','Oleg'))
        except TimeoutError: pass
        exact(bye,'Missing outgoing BYE');say(f'/exit: sent BYE; process exit 0 in {report["exit_s"]} s')
        for u in udp:u.close()
    elif group=='pair':
        A=Chat(a,ips[0],'1205','Олег');B=Chat(ips[0],a,'1206','Миша')
        time.sleep(3.55)
        for app,uid in [(A,'1206'),(B,'1205')]:
            m=app.mark();app.cmd('/list');app.has(m,uid);say(app.uid+' /list:\n'+app.after(m).strip())
        for frm,to,message in [(A,B,'Привет, Миша! Два слова | ещё текст.'),(B,A,'Ответ получен.'),(A,B,('Быстрый ввод без потери пробелов. '*23).strip())]:
            m=to.mark();frm.cmd('/msg '+to.uid+' '+message);to.has(m,message)
            say(f'{frm.uid} -> {to.uid}: verified {len(message)} Unicode characters / {len(message.encode())} UTF-8 bytes: '+message[:70])
        report['A_exit_s']=A.exit();time.sleep(.4);m=B.mark();B.cmd('/list');time.sleep(.25)
        exact('1205' not in B.after(m) and B.after(m).strip(),'BYE remaining');report['B_exit_s']=B.exit()
    elif group=='load':
        A=Chat(a,ips[0],'1205','Oleg');time.sleep(.5)
        exact(inbound(a,'Warmup')==wire('ACK','1205','Oleg','',True),'warmup')
        samples={}
        for i in range(201):
            if i:
                ans=inbound(a,'Нагрузка '+str(i));exact(ans==wire('ACK','1205','Oleg','',True),f'message {i} ACK')
            if i in (0,50,100,150,200):
                samples[str(i)]=metrics(A.p.pid);say(f'{i:3} messages | {samples[str(i)]}')
        report['resources']=samples;report['connections_with_ack']=200;report['exit_s']=A.exit()
        say(f'200 new TCP connections / 200 correct ACK; /exit = 0 in {report["exit_s"]} s.')
    else: raise ValueError(group)
    report['status']='PASS'
except BaseException as e:
    report['status']='FAIL';report['reason']=repr(e);say('FAIL '+repr(e))
finally:
    for app in procs:
        if app.p.poll() is None: app.p.kill();app.p.wait(3)
        (out/f'{group}.{app.uid}.stdout.txt').write_text(app.after(0), encoding='utf8')
    (out/f'{group}.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf8')
    (out/f'{group}.log').write_text('\n'.join(events)+'\n',encoding='utf8')
sys.exit(report['status']!='PASS')

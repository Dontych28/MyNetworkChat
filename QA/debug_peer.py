from pathlib import Path
import subprocess as S,socket,time,sys,os
root=Path(__file__).resolve().parents[1]
ev=root/'QA/evidence'
tag=sys.argv[1]
a='127.0.0.41';port=49500
p=S.Popen([str(root/'x64/Debug/MyNetworkChat.exe'),'--local','--bind',a,'--broadcast','127.0.0.42'],stdin=S.PIPE,stdout=S.PIPE,stderr=S.STDOUT,creationflags=S.CREATE_NO_WINDOW)
def put(s):p.stdin.write((s+'\n').encode());p.stdin.flush()
try:
    put('1205');put('Oleg')
    (ev/(tag+'.pid')).write_text(str(p.pid),encoding='ascii')
    end=time.monotonic()+120
    while not (ev/(tag+'.go')).exists() and time.monotonic()<end:time.sleep(.12)
    if not (ev/(tag+'.go')).exists():raise TimeoutError('No debugger signal')
    with socket.create_connection((a,port),2) as c:
        c.settimeout(45);c.sendall(b'ITTOP|1|MSG|1206|Misha|Debugger check\n')
        ack=c.makefile('rb').readline(200);assert ack==b'ITTOP|1|ACK|1205|Oleg|\n',ack
    put('/exit');rc=p.wait(10);assert rc==0
    (ev/(tag+'.peer.log')).write_text(f'ACK={ack!r}; /exit={rc}',encoding='utf8')
finally:
    if p.poll() is None:p.kill();p.wait(3)

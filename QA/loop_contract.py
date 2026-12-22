from pathlib import Path
import contextlib,hashlib,io,json,socket,subprocess as S,sys,time,threading
from loop_samples import send_examples
qa=Path(__file__).resolve().parent
exe=qa.parent/'x64/Release/MyNetworkChat.exe'
ev=qa/'evidence'
a='127.0.0.51'; b='127.0.0.52'; port=49500
logs=io.StringIO();raw=bytearray()
result={'release_sha256':hashlib.sha256(exe.read_bytes()).hexdigest(),'status':'FAIL','target':a+':49500'}
p=S.Popen([str(exe),'--local','--bind',a,'--broadcast',b],stdin=S.PIPE,stdout=S.PIPE,stderr=S.STDOUT,creationflags=S.CREATE_NO_WINDOW)
def cmd(line):p.stdin.write((line+'\n').encode());p.stdin.flush()
def drain():
    while True:
        chunk=p.stdout.read1(8192)
        if not chunk:break
        raw.extend(chunk)
reader=threading.Thread(target=drain,daemon=True);reader.start()
try:
    with contextlib.redirect_stdout(logs),socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as receiver:
        receiver.bind((b,port));receiver.settimeout(4)
        cmd('1205');cmd('Oleg')
        first,addr=receiver.recvfrom(1024)
        assert first==b'ITTOP|1|HELLO|1205|Oleg|' and addr[0]==a
        send_examples()
        time.sleep(.25);mark=len(raw);cmd('/list');time.sleep(.25)
        listed=bytes(raw[mark:]).decode('utf8').strip()
        assert 'В сети: 0' in listed and '1288' not in listed,listed
        print('/list:',listed);result['peer_count']=0
        with socket.create_connection((a,port),2) as con:
            con.settimeout(3);good='ITTOP|1|MSG|1206|Misha|Проверка после примеров\n'
            con.sendall(good.encode())
            ack=con.makefile('rb').readline(128)
            assert ack==b'ITTOP|1|ACK|1205|Oleg|\n',ack
            print('MSG:',good.strip());print('ACK:',ack.decode().strip())
        time.sleep(.08);assert 'Проверка после примеров' in raw.decode('utf8') and 'missing newline' not in raw.decode('utf8')
        mark=time.monotonic();cmd('/exit');rc=p.wait(5);assert rc==0
        result.update(status='PASS',valid_msg_delivered=True,ack=ack.decode().strip(),exit_code=rc,exit_s=round(time.monotonic()-mark,3))
        print('/exit:',rc,'in',result['exit_s'],'s')
except BaseException as e:result['error']=repr(e)
finally:
    if p.poll() is None:p.kill();p.wait(3)
    reader.join(1)
    (ev/'loop_contract.log').write_text(logs.getvalue(),encoding='utf8')
    (ev/'loop_contract.stdout.txt').write_bytes(raw)
    (ev/'loop_contract.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
print(json.dumps(result,ensure_ascii=False));sys.exit(result['status']!='PASS')

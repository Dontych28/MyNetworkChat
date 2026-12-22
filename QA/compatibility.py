"""Incoming compatibility check for MyNetworkChat; own isolated loopback addresses only."""
from pathlib import Path
import hashlib, json, socket, subprocess as sp, time
root = Path(__file__).resolve().parents[1]
exe = root / 'x64/Release/MyNetworkChat.exe'
target = ('127.0.0.39', 49500)
cases = [('udp', b'ITTOP|1|HELLO|1206_2|PeerA||', True), ('udp', b'ITTOP|1|HELLO|1207|PeerB||', True)]
for kind in ('HELLO', 'BYE', 'ACK'):
    transport = 'tcp' if kind == 'ACK' else 'udp'
    head = f'ITTOP|1|{kind}|1205|Test|'.encode()
    end = b'\n' if transport == 'tcp' else b''
    for tail, valid in ((b'', True), (b'|', True), (b'||', False), (b'garbage', False)):
        cases.append((transport, head + tail + end, valid))
    other = 'tcp' if transport == 'udp' else 'udp'
    cases.append((other, head + b'|' + (b'\n' if other == 'tcp' else b''), False))
cases.extend([('tcp', b'ITTOP|1|MSG|1205|Test|a|b\n', True), ('tcp', b'ITTOP|1|ACK|1205|Test||', False)])
for protocol, frame, expected in cases:
    r = sp.run([exe, '--check-frame', protocol], input=frame, capture_output=True, timeout=3)
    assert (r.returncode, r.stdout.strip()) == ((0,b'VALID') if expected else (1,b'INVALID'))

app = sp.Popen([exe,'--local','--bind',target[0],'--broadcast',target[0]],stdin=sp.PIPE,
               stdout=sp.PIPE, stderr=sp.STDOUT, creationflags=sp.CREATE_NO_WINDOW)
def command(text):
    app.stdin.write((text + '\n').encode()); app.stdin.flush()
try:
    command('1205'); command('TestLocal'); time.sleep(.6)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b:
        a.bind(('127.0.0.40',0)); b.bind(('127.0.0.41',0))
        a.sendto(cases[0][1],target); b.sendto(cases[1][1],target); time.sleep(.25)
        command('/list'); time.sleep(.25)
        a.sendto(b'ITTOP|1|BYE|1206_2|PeerA||',target); time.sleep(.25); command('/list')
        time.sleep(.15); command('/exit'); out = app.communicate(timeout=4)[0].decode('utf-8')
    assert app.returncode == 0 and 'В сети: 2' in out and 'В сети: 1' in out
    first, second = out.split('В сети: 1'); assert '1206_2' in first and '1207' in first and 'PeerA' not in second and 'PeerB' in second
    result = {'binary_sha256': hashlib.sha256(exe.read_bytes()).hexdigest(), 'scope': 'Windows loopback; synthetic peers',
              'offline_cases': len(cases), 'udp_list_after_hello_and_bye': out.splitlines(), 'exit': app.returncode, 'status': 'PASS'}
    path = root / 'QA/evidence/compatibility_list.json'; path.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n', 'utf-8')
    print(f'PASS: {len(cases)} frame cases, two actual UDP announcements and one departure.')
finally:
    if app.poll() is None: app.kill(); app.wait()

"""Send Win32 KEY_EVENT records only to an explicitly created, hidden local test console."""
import ctypes as C, ctypes.wintypes as W, json, socket, subprocess as S, time, sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
out = root/'QA/evidence'
k = C.WinDLL('kernel32', use_last_error=True)
class XY(C.Structure): _fields_=[('x',W.SHORT),('y',W.SHORT)]
class CSBI(C.Structure):
    _fields_=[('size',XY),('pos',XY),('attr',W.WORD),('win',W.SMALL_RECT),('max',XY)]
class Key(C.Structure):
    _fields_=[('down',W.BOOL),('repeat',W.WORD),('vk',W.WORD),('scan',W.WORD),('char',W.WCHAR),('state',W.DWORD)]
class In(C.Structure):
    _fields_=[('type',W.WORD),('reserved',W.WORD),('key',Key)]
k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
k.GetConsoleScreenBufferInfo.argtypes=[W.HANDLE,C.POINTER(CSBI)]
k.WriteConsoleInputW.argtypes=[W.HANDLE,C.POINTER(In),W.DWORD,C.POINTER(W.DWORD)]
k.AttachConsole.argtypes=[W.DWORD];k.CloseHandle.argtypes=[W.HANDLE]
config = S.STARTUPINFO();config.dwFlags=S.STARTF_USESHOWWINDOW;config.wShowWindow=S.SW_HIDE
exe=root/'x64/Release/MyNetworkChat.exe';a='127.0.0.31';b='127.0.0.32';p=49500
child=S.Popen([str(exe),'--local','--bind',a,'--broadcast',b],creationflags=S.CREATE_NEW_CONSOLE,startupinfo=config)
result={'status':'FAIL','exe':exe.name,'method':'Win32 WriteConsoleInputW -> real CONIN$ / ReadConsoleW (hidden console)'}
inp,disp=None,None
def state():
    info=CSBI()
    if not k.GetConsoleScreenBufferInfo(disp, C.byref(info)): raise C.WinError(C.get_last_error())
    return [info.pos.x,info.pos.y]
def enter(s):
    ev=[]
    for ch in s:
        for down in (True,False):
            ev.append(In(1,0,Key(down,1,13 if ch=='\r' else (32 if ch==' ' else 65),0,ch,0)))
    n=W.DWORD(); buf=(In*len(ev))(*ev)
    if not k.WriteConsoleInputW(inp,buf,len(buf),C.byref(n)) or n.value!=len(buf):raise RuntimeError(('write',n.value,len(buf)))
try:
    k.FreeConsole()
    for _ in range(100):
        if k.AttachConsole(child.pid):break
        time.sleep(.025)
    else: raise C.WinError(C.get_last_error())
    inp=k.CreateFileW('CONIN$',0xc0000000,3,None,3,0,None)
    disp=k.CreateFileW('CONOUT$',0xc0000000,3,None,3,0,None)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp,socket.socket() as srv:
        udp.bind((b,p));udp.settimeout(4);srv.bind((b,p));srv.listen(1);srv.settimeout(8)
        enter('1205\r');time.sleep(.12);enter('Олег\r');data,_=udp.recvfrom(1024)
        assert data=='ITTOP|1|HELLO|1205|Олег|'.encode(),data
        udp.sendto(b'ITTOP|1|HELLO|1206|Misha|',(a,p));time.sleep(.15)
        result['cursor_before']=state()
        message=('Привет '*100).rstrip()
        t=time.monotonic();enter('/msg 1206 '+message)
        result['enqueue_ms']=round((time.monotonic()-t)*1000,1)
        time.sleep(.32);result['cursor_after_typing']=state();result['alive_before_enter']=child.poll() is None
        enter('\r');conn,_=srv.accept()
        with conn:
            conn.settimeout(3);got=conn.makefile('rb').readline(32768)
            assert got==('ITTOP|1|MSG|1205|Олег|'+message+'\n').encode(),(len(got),got[:80])
            conn.sendall(b'ITTOP|1|ACK|1206|Misha|\n')
        time.sleep(.15);result['cursor_after_enter']=state()
        result.update(chars=len(message),utf8_bytes=len(message.encode()),spaces=message.count(' '),wire_bytes_equal=True)
        t=time.monotonic();enter('/exit\r');rc=child.wait(timeout=6)
        result.update(exit_code=rc,exit_s=round(time.monotonic()-t,3));assert rc==0
        result['status']='PASS'
except BaseException as e:result['reason']=repr(e)
finally:
    if child.poll() is None:child.kill();child.wait(4)
    if inp:k.CloseHandle(inp)
    if disp:k.CloseHandle(disp)
    k.FreeConsole()
    (out/'console_input.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
sys.exit(result['status']!='PASS')

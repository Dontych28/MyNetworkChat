from pathlib import Path
import subprocess as sp, sys
exe = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "x64/Release/MyNetworkChat.exe"
cases = [("udp", b"ITTOP|1|HELLO|1205|Oleg|", True), ("tcp", b"ITTOP|1|ACK|1205|Oleg|\n", True),
         ("udp", b"", False), ("udp", b"NOTE", False), ("udp", b"ITTOP|2|HELLO|1205|Oleg|", False),
         ("udp", b"ITTOP|1|HELLO|1205", False), ("tcp", b"ITTOP|1|MSG|1205|Oleg|text", False)]
for transport, frame, expected in cases:
    run = sp.run([str(exe), "--check-frame", transport], input=frame, capture_output=True, timeout=3)
    valid = run.returncode == 0 and run.stdout.strip() == b"VALID"
    rejected = run.returncode == 1 and run.stdout.strip() == b"INVALID"
    print(transport, repr(frame), run.stdout.decode().strip())
    assert valid if expected else rejected
print(f"PASS: {len(cases)} / {len(cases)}; offline parser, no sockets.")

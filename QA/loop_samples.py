"""Four fixed format examples, only against the dedicated local QA instance."""
import socket
def send_examples():
    target = ("127.0.0.51", 49500)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.52", 0))
        for frame in (b"", b"HELLO", b"ITTOP|1|HELLO|1288"):
            n = udp.sendto(frame, target)
            print("UDP sent:", repr(frame), n, "bytes")
    with socket.create_connection(target, timeout=4) as tcp:
        tcp.sendall(b"ITTOP|1|MSG|1288|Fixture|missing newline")
        tcp.shutdown(socket.SHUT_WR)
        answer = tcp.recv(128)
        print("TCP no LF: reply =", repr(answer)); assert answer == b""

#!/usr/bin/env python3
"""
极简沙箱内 TCP -> Unix Domain Socket 转发桥（零依赖，仅用 Python 标准库）

为什么需要它？
  沙箱开启了 --unshare-net（独立 Network Namespace），发不出任何直连外网的包，
  也连不上宿主机的 127.0.0.1；唯一穿过隔离墙的通道是挂载进来的 Unix Socket 文件。
  本脚本在沙箱内部 127.0.0.1 监听随机本地端口，把 curl / pip / npm 的 HTTP_PROXY
  流量原样通过 Unix Socket 搬运给宿主机审查代理，业务命令退出后自动销毁。
"""

import os
import signal
import socket
import subprocess
import sys
import threading


def pipe_sockets(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(client: socket.socket, uds_path: str) -> None:
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(uds_path)
    except OSError:
        client.close()
        upstream.close()
        return

    t1 = threading.Thread(target=pipe_sockets, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=pipe_sockets, args=(upstream, client), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    client.close()
    upstream.close()


def accept_loop(server: socket.socket, uds_path: str) -> None:
    while True:
        try:
            client, _ = server.accept()
        except OSError:
            break
        threading.Thread(
            target=handle_client, args=(client, uds_path), daemon=True
        ).start()


def main() -> None:
    args = sys.argv[1:]
    if len(args) < 4 or args[0] != "--sock" or "--" not in args:
        print("用法: proxy-bridge.py --sock <uds_path> -- <cmd> [args...]", file=sys.stderr)
        sys.exit(2)

    uds_path = args[1]
    sep = args.index("--")
    cmd = args[sep + 1 :]
    if not cmd:
        print("缺少要执行的命令", file=sys.stderr)
        sys.exit(2)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(64)
    port = server.getsockname()[1]

    threading.Thread(target=accept_loop, args=(server, uds_path), daemon=True).start()

    proxy_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["HTTP_PROXY"] = proxy_url
    env["HTTPS_PROXY"] = proxy_url
    env["http_proxy"] = proxy_url
    env["https_proxy"] = proxy_url
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""

    try:
        completed = subprocess.run(cmd, env=env)
        rc = completed.returncode
    except FileNotFoundError:
        print(f"execvp {cmd[0]}: No such file or directory", file=sys.stderr)
        sys.exit(127)
    except PermissionError:
        print(f"execvp {cmd[0]}: Permission denied", file=sys.stderr)
        sys.exit(126)
    finally:
        server.close()

    # 若子进程死于信号（rc < 0），向自身还原同一终止信号，确保外层精准收到真实 signal（而非 247 畸形退出码）
    if rc < 0:
        sig = -rc
        # POSIX 禁止对 SIGKILL(9)/SIGSTOP(19) 调用 sigaction，必须单独包裹，绝不可跳过后续 os.kill！
        try:
            signal.signal(sig, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
        try:
            os.kill(os.getpid(), sig)
        except OSError:
            pass
        sys.exit(128 + sig)
    sys.exit(rc)


if __name__ == "__main__":
    main()

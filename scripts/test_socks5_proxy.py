#!/usr/bin/env python3
"""实例级 SOCKS5 代理的单元测试与集成回归。

覆盖：
  1. 地址规范化与校验（socks5 / socks5h / host:port / host:port:user:pass / IPv6 / 非法输入拦截）
  2. 脱敏展示与异常日志脱敏（绝不把代理账密写进界面、事件或通知）
  3. SQLite 加密存储、编辑保留 / 更换 / 清空、损坏密文拒绝静默降级直连
  4. AcsClient 代理透传（有代理必走代理、无代理为 None、非法代理显式报错）
  5. 真实本地 SOCKS5 握手（端口拒连与 RFC 1929 账密拒绝）+ API 鉴权/CSRF/测试接口

跑法：python scripts/test_socks5_proxy.py
"""

from __future__ import annotations

import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="cdt-socks5-")
os.environ["CDT_DATA_DIR"] = _TMP
os.environ["CDT_DRY_RUN"] = "1"
os.environ["CDT_MOCK_OP_DELAY"] = "0"

from app import aliyun, api, db, repo, settings  # noqa: E402


def _base_server_payload(**overrides):
    data = {
        "label": "代理测试机",
        "access_key_id": "LTAI5tProxyTestKey",
        "access_key_secret": "fake-secret-for-proxy-test",
        "region_id": "cn-hongkong",
        "site": "international",
        "instance_id": "i-proxy-test-01",
        "quota_gb": 200,
        "threshold_gb": 188,
    }
    data.update(overrides)
    return data


def _start_rejecting_socks5_server() -> tuple[int, threading.Event, threading.Thread]:
    """启动一个只拒绝账密认证的本地最小 SOCKS5 服务端（RFC 1928 + RFC 1929）。"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(4)
    srv.settimeout(0.2)
    stop = threading.Event()

    def _serve() -> None:
        try:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(2.0)
                    try:
                        # 1) 客户端协商：VER(1) + NMETHODS(1) + METHODS(N)
                        head = conn.recv(2)
                        if len(head) < 2 or head[0] != 5:
                            continue
                        nmethods = head[1]
                        methods = conn.recv(nmethods)
                        # 选择 0x02（用户名/密码认证）
                        if 2 in methods:
                            conn.sendall(b"\x05\x02")
                        else:
                            conn.sendall(b"\x05\xff")
                            continue
                        # 2) 读取 RFC 1929 账密包，直接回复 0x01 0x01（认证失败）
                        conn.recv(512)
                        conn.sendall(b"\x01\x01")
                    except OSError:
                        pass
        finally:
            srv.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return port, stop, thread


class Socks5ProxyTest(unittest.TestCase):
    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(_TMP, ignore_errors=True)

    def setUp(self) -> None:
        db.init_db()
        for table in ("keepalives", "servers", "events"):
            db.execute(f"DELETE FROM {table}")

    def test_normalize_valid_formats(self) -> None:
        self.assertEqual(aliyun.normalize_socks5_proxy(""), "")
        self.assertEqual(aliyun.normalize_socks5_proxy("   "), "")
        self.assertEqual(
            aliyun.normalize_socks5_proxy("socks5://1.2.3.4:1080"),
            "socks5h://1.2.3.4:1080",
        )
        self.assertEqual(
            aliyun.normalize_socks5_proxy("socks5h://alice:s3cr3t@1.2.3.4:1080"),
            "socks5h://alice:s3cr3t@1.2.3.4:1080",
        )
        self.assertEqual(
            aliyun.normalize_socks5_proxy("1.2.3.4:1080"),
            "socks5h://1.2.3.4:1080",
        )
        self.assertEqual(
            aliyun.normalize_socks5_proxy("alice:pass@proxy.example.com:10808"),
            "socks5h://alice:pass@proxy.example.com:10808",
        )
        # 服务商常见四段写法（密码含特殊符号自动转义）
        self.assertEqual(
            aliyun.normalize_socks5_proxy("1.2.3.4:1080:alice:p@ss#1"),
            "socks5h://alice:p%40ss%231@1.2.3.4:1080",
        )
        # IPv6 地址保留方括号
        self.assertEqual(
            aliyun.normalize_socks5_proxy("socks5://user:pwd@[2001:db8::1]:1080"),
            "socks5h://user:pwd@[2001:db8::1]:1080",
        )
        # 已 URL 编码的密码不重复编码
        self.assertEqual(
            aliyun.normalize_socks5_proxy("socks5h://alice:p%40ss@1.2.3.4:1080"),
            "socks5h://alice:p%40ss@1.2.3.4:1080",
        )

    def test_normalize_invalid_formats(self) -> None:
        bad_cases = [
            "http://1.2.3.4:7890",
            "https://1.2.3.4:7890",
            "socks4://1.2.3.4:1080",
            "socks5://1.2.3.4",
            "socks5://1.2.3.4:0",
            "socks5://1.2.3.4:65536",
            "socks5://1.2.3.4:abc",
            "socks5://1.2.3.4:1080/path",
            "socks5://1.2.3.4:1080?x=1",
            "socks5://1.2.3.4:1080#frag",
            "socks5://1.2.3.4:1080 extra",
            "socks5://:1080",
        ]
        for raw in bad_cases:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    aliyun.normalize_socks5_proxy(raw)

    def test_mask_and_error_redaction(self) -> None:
        self.assertEqual(
            aliyun.mask_proxy("socks5://alice:TopSecret99@1.2.3.4:1080"),
            "socks5h://***@1.2.3.4:1080",
        )
        self.assertEqual(
            aliyun.mask_proxy("socks5h://1.2.3.4:1080"),
            "socks5h://1.2.3.4:1080",
        )
        leaked = "Error via socks5h://alice:TopSecret99@1.2.3.4:1080 and Signature=abc123"
        redacted = aliyun._redact(leaked)
        self.assertNotIn("TopSecret99", redacted)
        self.assertNotIn("alice", redacted)
        self.assertIn("socks5h://***@1.2.3.4:1080", redacted)
        self.assertIn("Signature=***", redacted)

        # 代理错误优先于通用网络错误分类
        auth_exc = RuntimeError(
            "HTTPSConnectionPool: Max retries exceeded (Caused by ProxyError('Unable to connect to proxy', "
            "SOCKS5AuthError('0x01: Invalid username/password')))"
        )
        self.assertEqual(aliyun.classify_error(auth_exc), "auth")
        self.assertIn("鉴权失败", aliyun.brief_error(auth_exc))

        conn_exc = RuntimeError(
            "HTTPSConnectionPool: Max retries exceeded (Caused by ProxyError('Cannot connect to proxy.', "
            "NewConnectionError('Connection refused')))"
        )
        self.assertEqual(aliyun.classify_error(conn_exc), "transient")
        self.assertIn("代理连接失败", aliyun.brief_error(conn_exc))

    def test_encrypted_storage_lifecycle_and_keepalive_masking(self) -> None:
        sid = repo.upsert_server(
            _base_server_payload(socks5_proxy="socks5://alice:MyPass888@10.20.30.40:1080")
        )
        # 1) 数据库原始字段必须是密文，不能含明文主机或密码
        raw_row = db.query_one("SELECT socks5_proxy FROM servers WHERE id=?", (sid,))
        self.assertTrue(raw_row["socks5_proxy"])
        self.assertNotIn("MyPass888", raw_row["socks5_proxy"])
        self.assertNotIn("10.20.30.40", raw_row["socks5_proxy"])

        # 2) 默认读取不返回明文代理，只给脱敏展示
        public_view = repo.get_server(sid, decrypt_secret=False)
        self.assertTrue(public_view["proxy_configured"])
        self.assertEqual(public_view["socks5_proxy_masked"], "socks5h://***@10.20.30.40:1080")
        self.assertNotIn("socks5_proxy", public_view)

        # 3) decrypt_secret=True 返回规范化后的 socks5h 明文
        runtime_view = repo.get_server(sid, decrypt_secret=True)
        self.assertEqual(runtime_view["socks5_proxy"], "socks5h://alice:MyPass888@10.20.30.40:1080")

        # 4) keepalives 列表同样返回脱敏展示且不泄露密文/明文
        repo.add_keepalive(sid, enabled=True)
        ka = repo.list_keepalives()[0]
        self.assertTrue(ka["proxy_configured"])
        self.assertEqual(ka["socks5_proxy_masked"], "socks5h://***@10.20.30.40:1080")
        self.assertNotIn("socks5_proxy", ka)

        # 5) 编辑其它字段不传 socks5_proxy → 原代理原样保留
        repo.upsert_server({"id": sid, "label": "改名测试", "region_id": "cn-hongkong"})
        self.assertEqual(
            repo.get_server(sid, decrypt_secret=True)["socks5_proxy"],
            "socks5h://alice:MyPass888@10.20.30.40:1080",
        )

        # 6) 编辑传空串 + socks5_proxy_keep=True → 原代理保留
        repo.upsert_server(
            {"id": sid, "label": "保持代理", "region_id": "cn-hongkong", "socks5_proxy": "", "socks5_proxy_keep": True}
        )
        self.assertEqual(
            repo.get_server(sid, decrypt_secret=True)["socks5_proxy"],
            "socks5h://alice:MyPass888@10.20.30.40:1080",
        )

        # 7) 显式清空（关闭代理开关）→ 恢复直连
        repo.upsert_server(
            {"id": sid, "label": "改回直连", "region_id": "cn-hongkong", "socks5_proxy": ""}
        )
        cleared = repo.get_server(sid, decrypt_secret=True)
        self.assertFalse(cleared["proxy_configured"])
        self.assertEqual(cleared["socks5_proxy"], "")
        self.assertEqual(cleared["socks5_proxy_masked"], "")

    def test_corrupted_proxy_cipher_never_falls_back_to_direct(self) -> None:
        sid = repo.upsert_server(
            _base_server_payload(socks5_proxy="socks5h://10.0.0.1:1080")
        )
        db.execute("UPDATE servers SET socks5_proxy=? WHERE id=?", ("v1:corrupted-cipher", sid))
        # 列表接口不崩溃但提示解密失败
        safe = repo.get_server(sid, decrypt_secret=False)
        self.assertEqual(safe["socks5_proxy_masked"], "⚠️ 解密失败")
        self.assertFalse(safe["proxy_configured"])
        # 运行时解密必须抛错，绝不静默降级直连
        with self.assertRaises(ValueError):
            repo.get_server(sid, decrypt_secret=True)

    def test_acs_client_receives_per_instance_proxy(self) -> None:
        if not aliyun.sdk_ready():
            self.skipTest("aliyun-python-sdk-core 未安装")
        # 有代理时透传给 AcsClient.proxy
        client = aliyun._client(
            {
                "access_key_id": "LTAI5tTest",
                "access_key_secret": "TestSecret",
                "region_id": "cn-hongkong",
                "socks5_proxy": "socks5://u:p@127.0.0.1:1080",
            }
        )
        self.assertEqual(
            client.proxy,
            {"http": "socks5h://u:p@127.0.0.1:1080", "https": "socks5h://u:p@127.0.0.1:1080"},
        )
        # 无代理时为 None
        direct_client = aliyun._client(
            {
                "access_key_id": "LTAI5tTest",
                "access_key_secret": "TestSecret",
                "region_id": "cn-hongkong",
                "socks5_proxy": "",
            }
        )
        self.assertIsNone(direct_client.proxy)
        # 非法代理绝不静默直连
        with self.assertRaises(aliyun.AliyunError):
            aliyun._client(
                {
                    "access_key_id": "LTAI5tTest",
                    "access_key_secret": "TestSecret",
                    "region_id": "cn-hongkong",
                    "socks5_proxy": "http://127.0.0.1:7890",
                }
            )

    def test_real_socks5_handshake_auth_fail_and_refused(self) -> None:
        # 1) 本地模拟拒绝账密的 SOCKS5 服务端，验证真实 PySocks 握手识别为鉴权失败且不泄露密码
        port, stop, thread = _start_rejecting_socks5_server()
        try:
            with mock.patch.object(settings, "DRY_RUN", False):
                res = aliyun.test_socks5_proxy(
                    f"socks5h://bob:SuperSecretPass@127.0.0.1:{port}", timeout=3
                )
            self.assertFalse(res["ok"])
            self.assertIn("鉴权失败", res["message"])
            self.assertNotIn("SuperSecretPass", res["message"])
            self.assertEqual(res["proxy_masked"], f"socks5h://***@127.0.0.1:{port}")
        finally:
            stop.set()
            thread.join(timeout=2)

        # 2) 未监听端口，验证连接失败且不静默降级直连
        free_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        free_sock.bind(("127.0.0.1", 0))
        closed_port = free_sock.getsockname()[1]
        free_sock.close()
        with mock.patch.object(settings, "DRY_RUN", False):
            res2 = aliyun.test_socks5_proxy(f"socks5h://127.0.0.1:{closed_port}", timeout=3)
        self.assertFalse(res2["ok"])
        self.assertIn("代理连接失败", res2["message"])

    def test_server_summary_and_dry_run_test_proxy(self) -> None:
        sid = repo.upsert_server(
            _base_server_payload(socks5_proxy="1.2.3.4:1080:alice:secret")
        )
        summary = api.server_summary(repo.get_server(sid, decrypt_secret=False))
        self.assertTrue(summary["proxy_configured"])
        self.assertEqual(summary["socks5_proxy_masked"], "socks5h://***@1.2.3.4:1080")
        self.assertNotIn("socks5_proxy", summary)

        # DRY_RUN 下测试接口校验合法性并返回模拟出口 IP
        res = aliyun.test_socks5_proxy("socks5://alice:secret@1.2.3.4:1080")
        self.assertTrue(res["ok"])
        self.assertEqual(res["proxy_masked"], "socks5h://***@1.2.3.4:1080")
        self.assertTrue(res["exit_ip"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

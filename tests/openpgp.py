#!/usr/bin/env python3
"""Detached-signature interoperability, with throwaway GnuPG homes and an isolated keyward agent."""
import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time

from acceptance import CLI, answer_prompts, client_env, run


def frame(s, b):
    s.sendall(struct.pack(">I", len(b)) + b)


def recv(s):
    def exact(n):
        data = b""
        while len(data) < n:
            part = s.recv(n-len(data))
            assert part
            data += part
        return data
    return exact(struct.unpack(">I", exact(4))[0])


def string(b):
    return struct.pack(">I", len(b)) + b


def fake_agent(path, status, signatures):
    """Stand-in control socket: answers status requests with `status`, and
    each signing request with the next canned signature.

    Returns a function that waits for it and raises anything it failed on."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen()
    server.settimeout(30)
    errors = []

    def serve():
        try:
            with server:
                pending = list(signatures)
                while pending:
                    conn, _ = server.accept()
                    with conn:
                        conn.settimeout(30)
                        request = recv(conn)
                        if request == b"\x01":
                            frame(conn, b"\x06" + status)
                            continue
                        assert request[:1] == b"\x08", request
                        frame(conn, b"\x06\x00")
                        while recv(conn) != b"\x00":
                            pass
                        frame(conn, b"\x06" + pending.pop(0))
        except BaseException as exc:  # reported by join()
            errors.append(exc)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def join():
        thread.join(timeout=60)
        assert not thread.is_alive(), "fake agent did not finish"
        if errors:
            raise errors[0]
    return join


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="keyward-pgp-", dir="/tmp") as tmp, contextlib.ExitStack() as cleanup:
        d = Path(tmp)
        tools = d / "tools"
        tools.mkdir()
        (tools / "fnox").symlink_to(os.environ.get("KEYWARD_TEST_FNOX") or shutil.which("fnox"))
        age = os.environ.get("KEYWARD_TEST_AGE_KEYGEN", "age-keygen")
        identity = d / "age"
        # A post-quantum vault key with KEYWARD_TEST_AGE_PQ=1 (age 1.3 or newer),
        # else a classic one (explicit: age 1.4 makes post-quantum keys by default).
        pq = os.environ.get("KEYWARD_TEST_AGE_PQ") == "1"
        usage = run(age, "-h", code=None)
        kind = ["-pq"] if pq else ["-pq=false"] if b"-pq" in usage.stdout + usage.stderr else []
        run(age, *kind, "-o", identity)
        recipient = run(age, "-y", identity).stdout.decode().strip()
        assert recipient.startswith("age1pq1") == pq, recipient
        env = client_env(d / "home", tools, d / "run")
        gnuhome = d / "gnupg"
        gnuhome.mkdir()
        env["GNUPGHOME"] = str(gnuhome)
        cleanup.callback(run, "gpgconf", "--kill", "all", env=env, code=None)

        def cli(*args, **kwargs):
            return run(CLI, *args, env=env, **kwargs)

        def gpg(*args, pw="", **kwargs):
            return run("gpg", "--batch", "--yes", "--pinentry-mode", "loopback",
                       "--passphrase", pw, *args, env=env, **kwargs)

        def generate(uid, **kwargs):
            gpg("--quick-generate-key", uid, "ed25519", "cert", "1y", **kwargs)
            rows = gpg("--with-colons", "--list-keys", uid).stdout.decode().splitlines()
            fp = next(r.split(":")[9] for r in rows if r.startswith("fpr:"))
            gpg("--quick-add-key", fp, "ed25519", "sign", "1y", **kwargs)
            return fp

        password = "disposable fixture password"
        release = generate("Release <release@example.invalid>", pw=password)
        other = generate("Vendor <vendor@example.invalid>")
        sub = gpg("--armor", "--export-secret-subkeys", release, pw=password).stdout
        public = gpg("--armor", "--export", release).stdout
        otherpub = gpg("--armor", "--export", other).stdout
        payload = d / "artifact"
        payload.write_bytes(bytes(range(256)) * 65536 + b"\x00EOF")
        sig = d / "artifact.asc"
        remote = d / "remote.git"
        run("git", "init", "-q", "--bare", remote, env=env)
        cli("settings", "set", "age-key-file", identity)
        cli("vault", "init", "--recipient", recipient, "--remote", remote)
        cli("gpg", "import", "release", "-", data=sub)
        cli("gpg", "import", "vendor", "-", data=otherpub)
        listed = cli("gpg", "list").stdout
        assert release.encode() in listed and b"public only" in listed
        # Human-readable primary expiry ("1y" above), in UTC.
        expires = time.strftime("expires %Y-", time.gmtime(time.time() + 365 * 86400)).encode()
        assert expires in listed and b" UTC" in listed, listed
        pubfile = d / "release.asc"
        pubfile.write_bytes(cli("gpg", "pub", "release").stdout)
        packets = gpg("--list-packets", pubfile).stdout
        assert b":public key packet:" in packets and b":secret" not in packets
        assert cli("gpg", "import", "release", "-", "--refresh", data=otherpub, code=None).returncode
        cli("gpg", "import", "release", "-", "--refresh", data=public)
        cli("agent", "start")
        cleanup.callback(cli, "agent", "stop", code=None)
        sign = [CLI, "gpg", "sign", "--key", "release", "--armor", payload]
        assert run(*sign, env=env, code=None).returncode and not sig.exists()
        # Without a terminal, unlock skips a GPG key with a passphrase (SSH
        # does not need it) and says so.
        unlocked = cli("agent", "unlock")
        assert b"OpenPGP key release: it has a passphrase" in unlocked.stderr, unlocked.stderr
        skipped = run(*sign, env=env, code=None)
        assert skipped.returncode == 3 and b"has a passphrase" in skipped.stderr, skipped.stderr
        # kw gpg sign in a terminal loads it, with a few passphrase attempts;
        # a fourth prompt would hang here.
        prompt = b"signing key passphrase"
        assert answer_prompts(sign, env, [prompt] * 3, [b"wrong"] * 3) != 0 and not sig.exists()
        assert answer_prompts(sign, env, [prompt] * 2, [b"wrong", password.encode()],
                              expect_success=True) == 0
        assert b"OpenPGP signer release" in cli("agent", "status").stdout
        assert mode(sig) == 0o600  # follows this script's umask
        gpg("--verify", sig, payload)
        assert release.encode() in cli("gpg", "verify", "--signer", "release", sig, payload).stdout
        assert cli("gpg", "sign", "--key", "vendor", payload, code=None).returncode
        assert cli("gpg", "verify", "--signer", "vendor", sig, payload, code=None).returncode
        bad = d / "tampered"
        bad.write_bytes(b"different")
        assert cli("gpg", "verify", "--cert", pubfile, sig, bad, code=None).returncode
        assert cli("gpg", "verify", "--cert", pubfile, "-", payload,
                   data=sig.read_bytes() * 2, code=None).returncode
        existing = sig.read_bytes()
        assert run(*sign, env=env, code=None).returncode and sig.read_bytes() == existing
        # Signatures are ordinary new files: 0644 under the default umask.
        shared = d / "shared.sig"
        previous = os.umask(0o022)
        try:
            cli("gpg", "sign", "--key", "release", "-o", shared, payload)
        finally:
            os.umask(previous)
        assert mode(shared) == 0o644
        gpg("--verify", shared, payload)
        # Genuine GPG signature checked with no HOME, encrypted vault or agent.
        native = d / "gpg.sig"
        gpg("--local-user", release, "--output", native, "--detach-sign", payload, pw=password)
        assert release.encode() in run(CLI, "gpg", "verify", "--cert", pubfile, native, payload,
                                       env={"PATH": "/usr/bin:/bin"}).stdout
        # GnuPG can verify the math on an old signature; keyward additionally
        # requires the pinned certificate and signer to be valid today.
        old = int(time.time()) - 7 * 86400
        expired_uid = "Retired <retired@example.invalid>"
        gpg("--faked-system-time", str(old), "--quick-generate-key", expired_uid, "ed25519", "sign", "1d")
        expired_pub, expired_sig = d / "expired.asc", d / "expired.sig"
        expired_pub.write_bytes(gpg("--armor", "--export", expired_uid).stdout)
        gpg("--faked-system-time", str(old+60), "--local-user", expired_uid, "-o", expired_sig,
            "--detach-sign", bad)
        expired = cli("gpg", "verify", "--cert", expired_pub, expired_sig, bad, code=None)
        assert expired.returncode and b"expired" in expired.stderr.lower(), expired.stderr

        # An in-flight stream is bound to an unlock generation. A fresh unlock
        # must not authorize completing the previous session's signature.
        vf = Path(env["KEYWARD_REPO"]) / "vault.toml"
        subkey = json.loads(cli("gpg", "show", "release", "--json").stdout)["signing_key"]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect(str(d / "run/control.sock"))
            frame(s, b"\x08" + string(b"release") + string(subkey.encode()))
            assert recv(s) == b"\x06\x00"  # loaded, no second prompt
            frame(s, b"\x01some bytes")
            cli("agent", "lock")
            cli("agent", "unlock")
            frame(s, b"\x00")
            reply = recv(s)
            assert reply == b"\x05agent locked or restarted during signing", reply
        assert b"OpenPGP signer" not in cli("agent", "status").stdout

        # Locking while the CLI streams: it reports the agent's reason rather
        # than the EPIPE of its next write.
        assert answer_prompts([*sign, "-o", d / "cached.asc"], env, [prompt], password.encode(),
                              expect_success=True) == 0
        proc = subprocess.Popen([str(CLI), "gpg", "sign", "--key", "release", "-"], env=env, bufsize=0,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = threading.Timer(60, proc.kill)  # a wedged CLI fails the test, not hangs it
        deadline.start()
        try:
            def feed(data):
                view = memoryview(data)
                while view:
                    view = view[proc.stdin.write(view):]
            # More than a pipe holds: the CLI is reading stdin, so it is streaming.
            feed(b"x" * (256 * 1024))
            cli("agent", "lock")
            with contextlib.suppress(BrokenPipeError):
                feed(b"y" * (16 * 1024 * 1024))
            with contextlib.suppress(BrokenPipeError):
                proc.stdin.close()
            err = proc.stderr.read()
            assert proc.wait(timeout=30) and b"agent locked or restarted during signing" in err, err
            assert b"Broken pipe" not in err and not proc.stdout.read(), err
        finally:
            deadline.cancel()
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            proc.wait()
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                with contextlib.suppress(BrokenPipeError):
                    pipe.close()
        cli("agent", "unlock")

        # A key change made here reaches an unlocked agent at once, without
        # another unlock, and so does a vault kw installs (an import, like a
        # pull): the agent and the certificate cache follow it.
        intruder = generate("Intruder <intruder@example.invalid>")
        before = d / "before-intruder.toml"
        cli("vault", "export", before)
        cli("gpg", "rm", "release", "--yes")
        cli("gpg", "import", "release", "-", data=gpg("--armor", "--export-secret-subkeys", intruder).stdout)
        swapped = d / "swapped.sig"
        cli("gpg", "sign", "--key", "release", "-o", swapped, payload)
        assert intruder.encode() in gpg("--status-fd=1", "--verify", swapped, payload).stdout
        imported = json.loads(cli("vault", "import", before, "--yes", "--json").stdout)
        assert imported["agent"] == "updated", imported
        # The restored key has a passphrase: the agent dropped the intruder's
        # key and holds none for release until it is asked for.
        refused = cli("gpg", "sign", "--key", "release", "-o", d / "x.sig", payload, code=None)
        assert refused.returncode == 3 and b"has a passphrase" in refused.stderr, refused.stderr
        assert answer_prompts([*sign, "-o", d / "restored-here.asc"], env, [prompt], password.encode(),
                              expect_success=True) == 0
        assert release.encode() in gpg("--status-fd=1", "--verify", d / "restored-here.asc", payload).stdout

        # And the CLI checks each signature against the certificate cached at
        # unlock before writing anything, whatever the agent returns.
        fake = {**env, "KEYWARD_RUNTIME_DIR": str(d / "fake")}
        (d / "fake").mkdir(mode=0o700)
        genuine = gpg("--local-user", release, "--detach-sign", "-o", "-", payload, pw=password).stdout
        foreign = gpg("--local-user", other, "--detach-sign", "-o", "-", payload).stdout
        subkey = json.loads(cli("gpg", "show", "release", "--json").stdout)["signing_key"]
        status = (f"agent running (unlocked, 0 identities); auto-lock: restart\n"
                  f"OpenPGP signer release: signing key {subkey} (primary {release})").encode()
        impostor_done = fake_agent(d / "fake/control.sock", status, [genuine, foreign, genuine])
        run(CLI, "gpg", "sign", "--key", "release", "-o", d / "faked.sig", payload, env=fake)
        gpg("--verify", d / "faked.sig", payload)
        for target, data in [(d / "foreign.sig", payload), (d / "mismatch.sig", bad)]:
            refused = run(CLI, "gpg", "sign", "--key", "release", "-o", target, data, env=fake, code=None)
            assert refused.returncode and b"certificate cached at unlock" in refused.stderr, refused.stderr
            assert not target.exists()
        impostor_done()

        cli("gpg", "rm", "vendor", "--yes")
        cfg = d / "fnox.toml"
        cfg.write_text(f'[providers.store]\ntype="age"\nrecipients=["{recipient}"]\n')
        env["KEYWARD_FNOX_CONFIG"] = str(cfg)
        ext = d / "ext.asc"
        ext.write_bytes(gpg("--armor", "--export-secret-subkeys", other).stdout)
        def store():
            run(tools / "fnox", "--no-daemon", "--config", cfg, "set", "SIGNER",
                "--provider", "store", "--from-file", ext, env=env)
        store()
        # A key added while the agent is unlocked signs at once.
        cli("gpg", "import", "external", "--fnox-secret", "SIGNER")
        def sign_external(**kwargs):
            return cli("gpg", "sign", "--key", "external", "-", data=b"fixture", **kwargs)
        assert sign_external().stdout
        cli("agent", "unlock")
        external_sig = sign_external().stdout
        assert cli("gpg", "verify", "--signer", "external", "-", bad, data=external_sig, code=None).returncode
        cfg.rename(d / "offline")
        assert sign_external().stdout
        cli("agent", "lock")
        cli("agent", "unlock")  # unresolved external GPG key never blocks SSH
        assert sign_external(code=None).returncode
        (d / "offline").rename(cfg)
        ext.write_bytes(sub)
        store()
        # A fnox secret holding another key is refused at unlock.
        assert b"not the pinned" in cli("agent", "unlock").stderr
        assert b"pinned" in sign_external(code=None).stderr
        cli("vault", "push", "--yes")
        assert b"PGP PRIVATE" not in vf.read_bytes() and release.encode() not in vf.read_bytes()
        second = client_env(d / "second", tools, d / "r2")
        run(CLI, "vault", "clone", remote, "--age-key-file", identity, env=second)
        run(CLI, "agent", "start", env=second)
        cleanup.callback(run, CLI, "agent", "stop", env=second, code=None)
        run(CLI, "agent", "unlock", env=second)
        restored = d / "restored.asc"
        assert answer_prompts([*sign, "-o", restored], second, [b"signing key passphrase"], password.encode()) == 0
        gpg("--verify", restored, payload)
        # Refresh with a genuine primary-key revocation. Neither cached signing
        # material nor re-importing an older public copy may undo revocation.
        revfile = gnuhome / "openpgp-revocs.d" / (release + ".rev")
        rev = revfile.read_bytes().split(b":-----BEGIN PGP PUBLIC KEY BLOCK-----", 1)[1]
        gpg("--import", data=b"-----BEGIN PGP PUBLIC KEY BLOCK-----" + rev)
        revoked = gpg("--armor", "--export", release).stdout
        run(CLI, "gpg", "import", "release", "-", "--refresh", data=revoked, env=second)
        run(CLI, "gpg", "import", "release", "-", "--refresh", data=public, env=second)
        refused = run(CLI, "gpg", "sign", "--key", "release", "-", data=b"x", env=second, code=None)
        assert refused.returncode and b"revoked" in refused.stderr, refused.stderr
        refused = run(CLI, "gpg", "verify", "--signer", "release", restored, payload, env=second, code=None)
        assert refused.returncode and b"revoked" in refused.stderr, refused.stderr
        print("Passed: protected signing subkey skipped at unlock and loaded in a terminal with "
              "bounded passphrase retries, stock GPG both directions, offline verification, "
              "tamper/expiry/revocation rejection, signature file modes, lock during signing "
              "(protocol and CLI), key changes and imported vaults reach the agent without an "
              "unlock, CLI refuses signatures not from the certificate cached at unlock, fnox key "
              "check, fresh Git restore"
              + (" (post-quantum vault key)" if pq else " (classic vault key)"))


if __name__ == "__main__":
    main()

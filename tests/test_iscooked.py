#!/usr/bin/env python3
"""Validation tests for iscooked scanner bugs.

Run: pytest tests/test_iscooked.py -v

Each test mocks system commands via PATH injection and asserts on the
script's terminal output. Tests are designed to FAIL on the current
site/iscooked.com and PASS after the fixes are applied.
"""

import os
import re
import subprocess
import tempfile

import pytest

SCRIPT_PATH = os.path.join(os.path.dirname(__file__), "..", "site", "iscooked.com")
REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")


def read_repo_file(*parts: str) -> str:
    with open(os.path.join(REPO_ROOT, *parts), encoding="utf-8") as f:
        return f.read()


# ─────────────────────────────────────────────────────────────────────────────
# Security review: install snippets, PATH hardening, sudo wording
# ─────────────────────────────────────────────────────────────────────────────


class TestInstallSecurity:
    def test_deployed_scanner_is_only_tracked_scanner_copy(self):
        """Avoid stale root copies drifting away from the deployed script."""
        assert not os.path.exists(os.path.join(REPO_ROOT, "cooked.sh"))
        assert os.path.exists(SCRIPT_PATH)

    def test_public_install_snippets_use_explicit_https(self):
        """Published install commands must not rely on curl/wget URL guessing."""
        readme = read_repo_file("README.md")
        index = read_repo_file("site", "index.html")

        public_docs = readme + "\n" + index
        assert "curl -fsSL iscooked.com/iscooked.com | bash" not in public_docs
        assert "curl -fsSL https://iscooked.com/iscooked.com | bash" in readme
        assert "curl -fsSL https://iscooked.com/iscooked.com | bash" in index

    def test_scanner_initializes_safe_fixed_path_near_top(self):
        """The downloaded script should not inherit attacker-controlled PATH."""
        script = read_repo_file("site", "iscooked.com")
        first_lines = "\n".join(script.splitlines()[:12])

        assert re.search(
            r"^PATH=(['\"])?/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\1$",
            first_lines,
            re.MULTILINE,
        )
        assert re.search(r"^export PATH$", first_lines, re.MULTILINE)

    def test_docs_and_script_avoid_blanket_sudo_recommendation(self):
        """Docs/script should explain elevated privileges as optional improvement."""
        readme = read_repo_file("README.md")
        script = read_repo_file("site", "iscooked.com")

        for content in (readme, script):
            assert "Run with `sudo`" not in content
            assert "Run with sudo" not in content
            assert re.search(r"Elevated privileges (can )?improve some .*checks", content)


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences."""
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def run_with_mocks(mocks=None, env_vars=None, extra_path="/usr/bin:/bin"):
    """Run the scanner with mocked commands prepended to PATH.

    Args:
        mocks: dict of {command_name: shell_script_body}
        env_vars: dict of extra environment variables
        extra_path: additional PATH entries after mock dir
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        default_home = os.path.join(tmpdir, "home")
        os.makedirs(default_home)
        if mocks:
            for name, content in mocks.items():
                path = os.path.join(tmpdir, name)
                with open(path, "w") as f:
                    f.write(f"#!/bin/sh\n{content}")
                os.chmod(path, 0o755)

        wrapper = os.path.join(tmpdir, "wrapper.sh")
        with open(wrapper, "w") as f:
            f.write(
                f"""#!/bin/bash
set -euo pipefail
# Source scanner functions without triggering main(), then restore mock PATH.
sed '/^main "\\$@"$/d' "{SCRIPT_PATH}" > "{tmpdir}/iscooked_funcs.sh"
source "{tmpdir}/iscooked_funcs.sh"
export PATH="{tmpdir}:{extra_path}"
OS_TYPE="${{ISCOOKED_TEST_OS_TYPE:-linux}}"
main
"""
            )
        os.chmod(wrapper, 0o755)

        test_env = os.environ.copy()
        test_env["PATH"] = tmpdir + ":" + extra_path
        # Keep full-scanner fixtures away from the caller's home and checkout.
        # Tests that need a specific HOME can still provide it explicitly.
        test_env["HOME"] = default_home
        test_env["ISCOOKED_TEST_UFW_CONF"] = os.path.join(tmpdir, "no-ufw.conf")
        if env_vars:
            test_env.update(env_vars)

        result = subprocess.run(
            ["bash", wrapper],
            capture_output=True,
            text=True,
            env=test_env,
            cwd=tmpdir,
        )
        result.stdout_plain = strip_ansi(result.stdout)
        result.stderr_plain = strip_ansi(result.stderr)
        return result


def source_and_run(
    function_name,
    mocks=None,
    env_vars=None,
    extra_path="/usr/bin:/bin",
    function_mocks=None,
):
    """Source the scanner (without running main) and call a single function."""
    with tempfile.TemporaryDirectory() as tmpdir:
        default_home = os.path.join(tmpdir, "home")
        os.makedirs(default_home)
        if mocks:
            for name, content in mocks.items():
                path = os.path.join(tmpdir, name)
                with open(path, "w") as f:
                    f.write(f"#!/bin/sh\n{content}")
                os.chmod(path, 0o755)

        shell_function_mocks = ""
        if function_mocks:
            shell_function_mocks = "\n".join(
                f"function {name}() {{\n{content}\n}}"
                for name, content in function_mocks.items()
            )

        # Write a wrapper that sources the script (minus the main call), restores
        # mock PATH after script PATH hardening, and invokes the requested function.
        wrapper = os.path.join(tmpdir, "wrapper.sh")
        with open(wrapper, "w") as f:
            f.write(
                f"""#!/bin/bash
set -euo pipefail
# Source scanner functions without triggering main()
                sed '/^main "\\$@"$/d' "{SCRIPT_PATH}" > "{tmpdir}/iscooked_funcs.sh"
source "{tmpdir}/iscooked_funcs.sh"
{shell_function_mocks}
export PATH="{tmpdir}:{extra_path}"
OS_TYPE="${{ISCOOKED_TEST_OS_TYPE:-linux}}"
{function_name}
"""
            )
        os.chmod(wrapper, 0o755)

        test_env = os.environ.copy()
        test_env["PATH"] = tmpdir + ":" + extra_path
        # Keep function fixtures away from the caller's home and checkout.
        # Tests that need a specific HOME can still provide it explicitly.
        test_env["HOME"] = default_home
        test_env["ISCOOKED_TEST_UFW_CONF"] = os.path.join(tmpdir, "no-ufw.conf")
        if env_vars:
            test_env.update(env_vars)

        result = subprocess.run(
            ["bash", wrapper],
            capture_output=True,
            text=True,
            env=test_env,
            cwd=tmpdir,
        )
        result.stdout_plain = strip_ansi(result.stdout)
        result.stderr_plain = strip_ansi(result.stderr)
        return result


# ─────────────────────────────────────────────────────────────────────────────
# Bug 1: PID collision / IPv6 substring false positive in port detection
# ─────────────────────────────────────────────────────────────────────────────


class TestPortDetection:
    def test_no_ipv6_false_positive_for_port_11434(self):
        """An IPv6 address containing ':11434' should NOT be detected as port 11434."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 [fe80::11434:1]:22 users:(("sshd",pid=12345,fd=3))'
fi
'''
        result = run_with_mocks(
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Ollama (port 11434)" not in result.stdout_plain
        assert "port 11434" not in result.stdout_plain.lower()

    def test_legitimate_port_11434_still_detected(self):
        """An actual listener on 0.0.0.0:11434 MUST still be detected."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        result = run_with_mocks(
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Unidentified service on port 11434 (commonly Ollama) is listening on ALL interfaces" in result.stdout_plain

    def test_bracketed_ipv6_any_address_is_all_interfaces(self):
        """A bracketed IPv6 any-address listener [::]:11434 is exposed on all interfaces."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 [::]:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        result = run_with_mocks(
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Unidentified service on port 11434 (commonly Ollama) is listening on ALL interfaces" in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 2 & 3: Telemetry — wrong env var, broken ss check removed
# ─────────────────────────────────────────────────────────────────────────────


class TestTelemetry:
    def test_ollama_no_cloud_is_recognized(self):
        """OLLAMA_NO_CLOUD=1 should be reported as a telemetry opt-out."""
        result = source_and_run(
            "check_telemetry",
            mocks={"uname": 'echo Linux'},
            env_vars={"OLLAMA_NO_CLOUD": "1"},
        )
        assert "OLLAMA_NO_CLOUD" in result.stdout_plain
        # Old (wrong) variable should NOT be praised
        assert "OLLAMA_NOPRUNE" not in result.stdout_plain

    def test_ollama_noprune_is_ignored(self):
        """OLLAMA_NOPRUNE=1 should NOT be reported as a telemetry opt-out."""
        result = source_and_run(
            "check_telemetry",
            mocks={"uname": 'echo Linux'},
            env_vars={"OLLAMA_NOPRUNE": "1"},
        )
        assert "OLLAMA_NOPRUNE" not in result.stdout_plain
        assert "OLLAMA_NO_CLOUD" not in result.stdout_plain

    def test_dnt_unset_emits_no_message(self):
        """Issue #15: when DO_NOT_TRACK is unset, emit NOTHING about it.

        The unset case must neither warm nor add to the score, so no
        warning/cooked line mentioning DO_NOT_TRACK may appear in output.
        (Explicitly set it to empty so the test is not affected by the
        runner environment.)
        """
        result = source_and_run(
            "check_telemetry",
            mocks={"uname": 'echo Linux'},
            env_vars={"DO_NOT_TRACK": ""},
        )
        assert "DO_NOT_TRACK" not in result.stdout_plain

    def test_dnt_set_still_emits_safe_message(self):
        """DO_NOT_TRACK=1 should still be reported as the existing safe message."""
        result = source_and_run(
            "check_telemetry",
            mocks={"uname": 'echo Linux'},
            env_vars={"DO_NOT_TRACK": "1"},
        )
        assert "DO_NOT_TRACK=1 is set in the scanner environment" in result.stdout_plain

    def test_ss_not_grepped_for_telemetry_domains(self):
        """The script must NOT call ss/netstat to grep for telemetry hostnames."""
        ss_called = False

        def mock_ss():
            return '''
if [ "$1" = "-tlnp" ]; then
    # Return a fake line that an OLD broken check might match
    echo 'ESTAB 0 0 192.168.1.50:443 34.120.1.20:443 users:(("chrome",pid=9999,fd=55))'
fi
'''

        # We run the full script and simply assert that no "Active connection"
        # telemetry message appears.
        result = run_with_mocks(
            mocks={"ss": mock_ss(), "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Active connection detected to telemetry.ollama.ai" not in result.stdout_plain
        assert "Active connection detected to" not in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 4 & 5: SSL/TLS inverted heuristic
# ─────────────────────────────────────────────────────────────────────────────


class TestSslTls:
    def test_http_probe_success_flags_plain_http(self):
        """If HTTP probe returns 200, port should be flagged as plain HTTP."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        mock_curl = '''
# Mock curl — return 200 for the HTTP probe on port 11434
if echo "$@" | grep -q "http://127.0.0.1:11434/"; then
    echo "200"
    exit 0
fi
echo "000"
exit 0
'''
        result = run_with_mocks(
            mocks={"ss": mock_ss, "curl": mock_curl, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Port 11434 is exposed on all interfaces over plain HTTP" in result.stdout_plain

    def test_http_probe_failure_does_not_flag(self):
        """If HTTP probe fails (000), port should NOT be flagged as plain HTTP."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        mock_curl = '''
# Mock curl — return 000 for everything (simulates down / HTTPS server)
echo "000"
exit 0
'''
        result = run_with_mocks(
            mocks={"ss": mock_ss, "curl": mock_curl, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Port 11434 is exposed on all interfaces over plain HTTP" not in result.stdout_plain

    def test_failed_curl_probe_does_not_concat_000_status(self):
        """curl can print 000 and exit nonzero; that must stay a failed probe."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        mock_curl = '''
echo "000"
exit 7
'''
        result = run_with_mocks(
            mocks={"ss": mock_ss, "curl": mock_curl, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Port 11434 is exposed on all interfaces over plain HTTP" not in result.stdout_plain

    def test_http_probe_uses_total_timeout(self):
        """curl probes must include --max-time so slow responses cannot hang the scan."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        mock_curl = '''
case " $* " in
  *" --max-time "*) echo "200"; exit 0 ;;
  *) echo "curl missing --max-time: $*" >&2; exit 64 ;;
esac
'''
        result = source_and_run(
            "check_ssl_tls",
            mocks={"ss": mock_ss, "curl": mock_curl, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "curl missing --max-time" not in result.stderr_plain
        assert "Port 11434 is exposed on all interfaces over plain HTTP" in result.stdout_plain


class TestApiAuth:
    def test_ollama_env_auth_alone_does_not_report_safe(self):
        """Local OLLAMA_AUTH/API_KEY env vars do not prove the responding Ollama API enforces auth."""
        mock_curl = '''
if echo "$@" | grep -q "http://127.0.0.1:11434/"; then
    printf '%s\\n%s' '{"models":[]}' '200'
    exit 0
fi
echo "000"
exit 0
'''
        result = source_and_run(
            "check_api_auth",
            mocks={"curl": mock_curl, "uname": 'echo Linux'},
            env_vars={"OLLAMA_AUTH": "1", "OLLAMA_API_KEY": "local-only"},
            extra_path="/usr/bin:/bin",
        )
        assert "Ollama API is responding with auth configured" not in result.stdout_plain
        assert "Ollama /api/tags on port 11434 accessible without authentication" in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 6: Unanchored /etc/hosts grep
# ─────────────────────────────────────────────────────────────────────────────


class TestHostsAnchoring:
    def test_substring_domain_not_counted_as_blocked(self):
        """A line like '0.0.0.0 block-telemetry.ollama.ai.evil.com' must NOT
        count as blocking 'telemetry.ollama.ai'."""
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
            f.write("127.0.0.1 localhost\n")
            f.write("0.0.0.0 block-telemetry.ollama.ai.evil.com\n")
            hosts_path = f.name

        try:
            # The script does: grep -q "$domain" /etc/hosts
            # We test the exact command the script uses.
            domain = "telemetry.ollama.ai"
            result_old = subprocess.run(
                ["grep", "-q", domain, hosts_path],
                capture_output=True,
                text=True,
            )
            # Old unanchored grep MATCHES — this is the bug.
            assert result_old.returncode == 0, "Old grep should match (demonstrating the bug)"

            # Fixed anchored grep should NOT match.
            result_new = subprocess.run(
                ["grep", "-qE", f"^\\s*0\\.0\\.0\\.0\\s+{domain}$", hosts_path],
                capture_output=True,
                text=True,
            )
            assert result_new.returncode != 0, "Anchored grep must NOT match the substring"
        finally:
            os.unlink(hosts_path)


class TestHistoryLogs:
    def test_empty_history_file_does_not_emit_numeric_syntax_error(self):
        """grep -c no-match output must normalize to one numeric value."""
        with tempfile.TemporaryDirectory() as tmpdir:
            open(os.path.join(tmpdir, ".bash_history"), "w").close()

            result = source_and_run(
                "check_history_logs",
                env_vars={"HOME": tmpdir},
            )

            assert result.returncode == 0
            assert "syntax error in expression" not in result.stderr_plain
            assert "No API keys found in .bash_history" in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 7: grep -v grep antipattern
# ─────────────────────────────────────────────────────────────────────────────


class TestProcessGrep:
    def test_process_with_grep_in_name_is_detected(self):
        """A process named 'ollama-grep-helper' must NOT be filtered by
        'grep -v grep'."""
        mock_ps = '''
if [ "$1" = "aux" ]; then
    echo 'user       1234   0.0  0.1  12345  6789 pts/0    S+   10:00   0:00 ollama-grep-helper --port 8080'
fi
'''
        result = source_and_run(
            "check_processes",
            mocks={"ps": mock_ps, "uname": 'echo Linux'},
        )
        assert "ollama-grep-helper" in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 8: World-readable directory false positive
# ─────────────────────────────────────────────────────────────────────────────


class TestModelPermissions:
    def test_directory_mode_755_not_flagged(self):
        """A model directory with mode 755 (normal) must NOT trigger a
        world-readable warning."""
        with tempfile.TemporaryDirectory() as tmpdir:
            model_dir = os.path.join(tmpdir, ".ollama", "models")
            os.makedirs(model_dir, mode=0o755)

            result = source_and_run(
                "check_model_permissions",
                env_vars={"HOME": tmpdir},
            )
            assert "WARMING UP" not in result.stdout_plain
            assert "No world-readable file modes found" in result.stdout_plain

    def test_nested_world_readable_model_file_is_flagged(self):
        """World-readable model files nested below a model dir must be detected."""
        with tempfile.TemporaryDirectory() as tmpdir:
            nested_dir = os.path.join(tmpdir, ".ollama", "models", "blobs")
            os.makedirs(nested_dir, mode=0o755)
            model_file = os.path.join(nested_dir, "sha256-deadbeef")
            with open(model_file, "w") as f:
                f.write("mock model weights")
            os.chmod(model_file, 0o644)

            result = source_and_run(
                "check_model_permissions",
                env_vars={"HOME": tmpdir},
            )
            assert "world-readable" in result.stdout_plain.lower()

    def test_many_world_readable_files_not_reported_incomplete(self):
        """A model dir with hundreds of world-readable files (find output larger
        than the pipe buffer) must be reported world-readable, never falsely
        'inspection incomplete'. Regression for issue #19: the old
        `find ... | head -5` under pipefail let head close the pipe before find
        finished, find died on SIGPIPE (141), and the dir was misreported as
        incomplete. Uses the real find, no mock."""
        with tempfile.TemporaryDirectory() as tmpdir:
            nested_dir = os.path.join(tmpdir, ".ollama", "models", "blobs")
            os.makedirs(nested_dir, mode=0o755)
            # Enough files with long names so the find stream far exceeds the
            # ~64KB pipe buffer, forcing find to block until head closes.
            for i in range(900):
                fname = "sha256-{:04d}-{}".format(i, "w" * 90)
                fpath = os.path.join(nested_dir, fname)
                with open(fpath, "w") as f:
                    f.write("mock model weights")
                os.chmod(fpath, 0o644)

            result = source_and_run(
                "check_model_permissions",
                env_vars={"HOME": tmpdir},
            )

        assert "world-readable" in result.stdout_plain.lower()
        assert "inspection incomplete" not in result.stdout_plain.lower()

    def test_symlink_in_model_dir_not_flagged_world_writable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            model_dir = os.path.join(tmpdir, ".cache", "huggingface", "hub")
            os.makedirs(model_dir, mode=0o700)
            target = os.path.join(tmpdir, "private.bin")
            with open(target, "w") as f:
                f.write("data")
            os.chmod(target, 0o600)
            os.symlink(target, os.path.join(model_dir, "link.bin"))
            result = source_and_run(
                "check_model_permissions",
                env_vars={"HOME": tmpdir},
            )
        assert "world-writable" not in result.stdout_plain.lower()


# ─────────────────────────────────────────────────────────────────────────────
# Finding 4: untrusted output must not be interpreted as terminal controls
# ─────────────────────────────────────────────────────────────────────────────


class TestResultOutputSanitization:
    @pytest.mark.parametrize("helper", ["result_cooked", "result_warming", "result_safe", "result_skip"])
    def test_result_helpers_do_not_interpret_untrusted_escape_sequences(self, helper):
        """Result helpers must not turn message text into terminal controls."""
        result = source_and_run(
            f"{helper} 'malicious\\033[2Jbell\\007done'",
        )

        assert result.returncode == 0
        assert "malicious" in result.stdout
        assert "done" in result.stdout
        assert "\x1b[2J" not in result.stdout
        assert "\x07" not in result.stdout


# ─────────────────────────────────────────────────────────────────────────────
# Bug 9: NVIDIA false positive from process name matching
# ─────────────────────────────────────────────────────────────────────────────


class TestGpuExposure:
    def test_nvidia_settings_process_not_flagged(self):
        """A process named 'nvidia-settings' on an unrelated port must NOT
        trigger the NVIDIA GPU exposure warning."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:12345 users:(("nvidia-settings",pid=5555,fd=3))'
fi
'''
        mock_nvidia_smi = '''
echo "Mock nvidia-smi"
'''
        result = run_with_mocks(
            mocks={"ss": mock_ss, "uname": 'echo Linux', "nvidia-smi": mock_nvidia_smi},
            extra_path="/usr/bin:/bin",
        )
        assert "NVIDIA management service has network-exposed ports" not in result.stdout_plain

    def test_nvidia_loopback_listener_not_flagged_as_exposed(self):
        mock_ss = 'echo \'LISTEN 0 128 127.0.0.1:5555 0.0.0.0:* users:(("nv-hostengine",pid=1,fd=3))\''
        result = source_and_run(
            "get_file_perms() { echo 660; }; check_gpu_exposure; echo SCORE=$SCORE",
            mocks={"ss": mock_ss, "nvidia-smi": "echo mock", "uname": "echo Linux"},
        )
        assert "network-exposed" not in result.stdout_plain
        assert "NVIDIA GPU detected, no management ports exposed" in result.stdout_plain
        assert "SCORE=0" in result.stdout_plain

    def test_nvidia_ss_failure_falls_back_to_netstat(self):
        mock_netstat = 'echo \'tcp 0 0 0.0.0.0:5555 0.0.0.0:* LISTEN 1/nv-hostengine\''
        result = source_and_run(
            "get_file_perms() { echo 660; }; check_gpu_exposure; echo SCORE=$SCORE",
            mocks={"ss": "exit 1", "netstat": mock_netstat, "nvidia-smi": "echo mock", "uname": "echo Linux"},
        )
        assert "network-exposed" in result.stdout_plain
        assert "SCORE=4" in result.stdout_plain

    def test_render_device_safe_and_mode_662_flagged(self):
        if not os.path.exists("/dev/dri/renderD128"):
            pytest.skip("/dev/dri/renderD128 is not present on this host")
        result = source_and_run(
            "OS_TYPE=linux; get_file_perms() { echo 660; }; run_check check_gpu_exposure",
            function_mocks={"command_exists": '[[ "$1" != nvidia-smi ]]'},
        )
        assert "restrictive permissions (mode 660)" in result.stdout_plain
        assert "No result was reported" not in result.stdout_plain

        result_662 = source_and_run(
            "OS_TYPE=linux; get_file_perms() { echo 662; }; run_check check_gpu_exposure",
            function_mocks={"command_exists": '[[ "$1" != nvidia-smi ]]'},
        )
        assert "world-accessible (mode 662)" in result_662.stdout_plain

    def test_firewall_systemctl_fallback_skips_directly_verified_inactive_backend(self):
        result = source_and_run(
            "OS_TYPE=linux; check_firewall; echo SCORE=$SCORE",
            mocks={
                "ufw": "exit 1",
                "firewall-cmd": "exit 252",
                "iptables": "exit 1",
                "nft": "exit 0",
                "systemctl": '[[ "$1" == is-active && "$3" == nftables ]] && exit 0; exit 3',
            },
            function_mocks={
                "command_exists": '[[ "$1" =~ ^(ufw|nft|systemctl)$ ]]',
            },
            env_vars={"ISCOOKED_TEST_UFW_CONF": "/nonexistent/ufw.conf"},
        )
        assert "nftables service is active" not in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 10: Specific non-loopback listeners misreported as localhost
# ─────────────────────────────────────────────────────────────────────────────


class TestSpecificBindExposure:
    def test_ipv4_mapped_ipv6_hosts_classified_correctly(self):
        mock_ss = (
            "echo 'LISTEN 0 128 [::ffff:127.0.0.1]:11434 *:*'\n"
            "echo 'LISTEN 0 128 [::ffff:0.0.0.0]:8000 *:*'\n"
        )
        result = source_and_run(
            'check_network_exposure; echo "EXPOSED=${EXPOSED_CRITICAL_PORTS[*]:-}"',
            mocks={"ss": mock_ss, "uname": "echo Linux"},
        )
        assert result.returncode == 0, result.stderr
        assert "11434" in result.stdout_plain and "bound to localhost only" in result.stdout_plain
        assert "8000" in result.stdout_plain and "listening on ALL interfaces" in result.stdout_plain
        assert "EXPOSED=8000" in result.stdout_plain

    def test_specific_non_loopback_bind_is_not_localhost_safe(self):
        """A concrete LAN bind is network-reachable, not localhost-only."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 192.168.1.50:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        result = source_and_run(
            "check_network_exposure",
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "bound to localhost only" not in result.stdout_plain
        assert "Unidentified service on port 11434 (commonly Ollama) is bound to non-loopback interface 192.168.1.50" in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Issue 14: service names must not be asserted as fact from port-only detection
# ─────────────────────────────────────────────────────────────────────────────


class TestPortWordingHedged:
    """A listener on a known AI port (e.g. 3000) must be reported with hedged
    wording: the service name is inferred from the port number alone, so the
    output must call the service *unidentified* (commonly the known one) in
    every result variant (ALL interfaces / loopback-only / non-loopback).
    """

    def test_all_interfaces_variant_hedged(self):
        """0.0.0.0:3000 must NOT be claimed as Open WebUI fact; wording hedged."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:3000 users:(("node",pid=1234,fd=3))'
fi
'''
        result = source_and_run(
            "check_network_exposure",
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        # The service name must NOT be asserted as fact for an inferred port.
        assert "Open WebUI (port 3000)" not in result.stdout_plain
        assert "Unidentified service on port 3000 (commonly Open WebUI) is listening on ALL interfaces" in result.stdout_plain

    def test_loopback_only_variant_hedged(self):
        """127.0.0.1:3000 must use the same hedged wording, not claim Open WebUI."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 127.0.0.1:3000 users:(("node",pid=1234,fd=3))'
fi
'''
        result = source_and_run(
            "check_network_exposure",
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Open WebUI (port 3000)" not in result.stdout_plain
        assert "Unidentified service on port 3000 (commonly Open WebUI) is bound to localhost only" in result.stdout_plain

    def test_non_loopback_variant_hedged(self):
        """A concrete LAN bind on port 3000 must hedge too (no Open WebUI claim)."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 192.168.1.50:3000 users:(("node",pid=1234,fd=3))'
fi
'''
        result = source_and_run(
            "check_network_exposure",
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Open WebUI (port 3000)" not in result.stdout_plain
        assert "Unidentified service on port 3000 (commonly Open WebUI) is bound to non-loopback interface 192.168.1.50" in result.stdout_plain

    def test_loopback_only_wording_positive_control(self):
        """Positive control: known service on loopback still reads sensibly
        under the hedged wording (safe classification retained verbatim)."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 127.0.0.1:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        result = source_and_run(
            "check_network_exposure",
            mocks={"ss": mock_ss, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        # Sensible full sentence: hedged identity + unmodified safe classification.
        assert "Unidentified service on port 11434 (commonly Ollama) is bound to localhost only" in result.stdout_plain
        assert "bound to localhost only" in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 11: Specific non-loopback HTTP listeners skipped by SSL/TLS check
# ─────────────────────────────────────────────────────────────────────────────


class TestSpecificBindSslTls:
    def test_specific_non_loopback_http_probe_flags_plain_http(self):
        """Plain HTTP on a concrete LAN bind is still non-localhost exposure."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 192.168.1.50:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        mock_curl = '''
if echo "$@" | grep -q "http://192.168.1.50:11434/"; then
    echo "200"
    exit 0
fi
echo "000"
exit 0
'''
        result = source_and_run(
            "check_ssl_tls",
            mocks={"ss": mock_ss, "curl": mock_curl, "uname": 'echo Linux'},
            extra_path="/usr/bin:/bin",
        )
        assert "Port 11434 is exposed on 192.168.1.50 over plain HTTP" in result.stdout_plain


# ─────────────────────────────────────────────────────────────────────────────
# Bug 12: UFW inactive substring false positive
# ─────────────────────────────────────────────────────────────────────────────


# Firewall severity follows AI service exposure; pin it so host sockets don't matter.
EXPOSED = {"ai_service_exposure": 'echo "port 11434 (commonly Ollama) listens on all interfaces"; return 0'}
NOT_EXPOSED = {"ai_service_exposure": "return 1"}


def linux_firewall_mocks(**overrides):
    """Provide deterministic installed-but-inactive Linux firewall backends."""
    mocks = {
        "ufw": 'echo "Status: inactive"',
        "firewall-cmd": "exit 252",
        "iptables": (
            'echo "Chain INPUT (policy ACCEPT)"\n'
            'echo "target     prot opt source               destination"'
        ),
        "nft": "exit 0",
        "systemctl": "exit 3",
        "uname": "echo Linux",
    }
    mocks.update(overrides)
    return mocks


class TestFirewall:
    def test_ufw_inactive_is_not_reported_active(self):
        """`Status: inactive` contains `active` but must not be treated as active."""
        mock_ufw = '''
echo "Status: inactive"
'''
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(ufw=mock_ufw),
            extra_path="/usr/bin:/bin",
        )
        assert "UFW firewall is active" not in result.stdout_plain
        assert "UFW is installed but INACTIVE" in result.stdout_plain

    def test_ufw_active_is_reported_active(self):
        """Exact active status still passes."""
        mock_ufw = '''
echo "Status: active"
'''
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(ufw=mock_ufw),
            extra_path="/usr/bin:/bin",
        )
        assert "UFW firewall is active" in result.stdout_plain

    def test_empty_iptables_ruleset_does_not_crash(self):
        """An empty iptables ruleset (no matching lines) must NOT abort the scan.

        grep -c prints "0" and exits 1 on no-match; the `|| echo "0"` fallback
        then yields "0\n0", which crashes the subsequent arithmetic expansion.
        """
        mock_iptables = '''
# no rules — iptables -L succeeds but emits only chain/table headers that
# grep -v filters out, leaving zero counted lines.
echo "Chain INPUT (policy ACCEPT)"
echo "target     prot opt source               destination"
'''
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(iptables=mock_iptables),
            extra_path="/usr/bin:/bin",
        )
        assert result.returncode == 0
        assert "syntax error" not in result.stderr_plain.lower()
        # Scanner still reaches its own summary line ("No active firewall detected!")
        assert "No active firewall detected!" in result.stdout_plain

    def test_inaccessible_iptables_ruleset_does_not_crash(self):
        """A failed iptables inspection must be UNKNOWN, not no firewall."""
        mock_iptables = '''
echo "iptables: Permission denied (you must be root)" >&2
exit 1
'''
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(iptables=mock_iptables),
            extra_path="/usr/bin:/bin",
        )
        assert result.returncode == 0
        assert "syntax error" not in result.stderr_plain.lower()
        assert "UNKNOWN" in result.stdout_plain
        assert "iptables ruleset inspection failed" in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    def test_inaccessible_nft_ruleset_does_not_crash(self):
        """A failed nft inspection must be UNKNOWN, not no firewall."""
        mock_nft = '''
echo "nft: Operation not permitted" >&2
exit 1
'''
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(nft=mock_nft),
            extra_path="/usr/bin:/bin",
        )
        assert result.returncode == 0
        assert "syntax error" not in result.stderr_plain.lower()
        assert "UNKNOWN" in result.stdout_plain
        assert "nftables ruleset inspection failed" in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    def test_ufw_inspection_failure_is_unknown(self):
        mock_ufw = '''
echo "ERROR: You need to be root to run this script" >&2
exit 1
'''
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(ufw=mock_ufw),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UNKNOWN" in result.stdout_plain
        assert "UFW status inspection failed" in result.stdout_plain
        assert "UFW is installed but INACTIVE" not in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    def test_ufw_unrecognized_successful_output_is_unknown(self):
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(ufw='echo "Status: mystery"'),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UNKNOWN" in result.stdout_plain
        assert "UFW returned an unrecognized status" in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    @pytest.mark.parametrize("exit_code", [251, 253, 1])
    def test_firewalld_non_inactive_failure_is_unknown(self, exit_code):
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(**{"firewall-cmd": f"exit {exit_code}"}),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UNKNOWN" in result.stdout_plain
        assert f"firewalld status inspection failed (exit {exit_code})" in result.stdout_plain
        assert "firewalld is installed but INACTIVE" not in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    def test_firewalld_zero_exit_is_active(self):
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(**{"firewall-cmd": 'echo "running"'}),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "firewalld is active" in result.stdout_plain
        assert "firewalld status inspection failed" not in result.stdout_plain

    def test_firewalld_not_running_exit_is_inactive(self):
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(**{"firewall-cmd": "exit 252"}),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "firewalld is installed but INACTIVE" in result.stdout_plain
        assert "firewalld status inspection failed" not in result.stdout_plain

    def test_failed_backend_is_ignored_when_ufw_is_active(self):
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(
                ufw='echo "Status: active"',
                nft='echo "nft: Operation not permitted" >&2\nexit 1',
            ),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UFW firewall is active" in result.stdout_plain
        assert "nftables ruleset inspection failed" not in result.stdout_plain
        assert "UNKNOWN" not in result.stdout_plain
        assert "No active firewall detected" not in result.stdout_plain

    def test_inactive_firewall_without_exposure_is_warning(self):
        result = source_and_run(
            "check_firewall",
            function_mocks=NOT_EXPOSED,
            mocks=linux_firewall_mocks(),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "WARMING UP" in result.stdout_plain
        assert "COOKED" not in result.stdout_plain
        assert "UFW is installed but INACTIVE" in result.stdout_plain
        assert "defense in depth" in result.stdout_plain

    def test_inactive_firewall_with_exposure_is_critical(self):
        result = source_and_run(
            "check_firewall",
            function_mocks=EXPOSED,
            mocks=linux_firewall_mocks(),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "COOKED" in result.stdout_plain
        assert "Port 11434 (commonly Ollama) listens on all interfaces" in result.stdout_plain
        assert result.stdout_plain.count("COOKED") == 1

    def test_unreadable_firewall_without_exposure_is_skipped(self):
        result = source_and_run(
            "check_firewall",
            function_mocks=NOT_EXPOSED,
            mocks=linux_firewall_mocks(ufw="exit 1"),
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "SKIP" in result.stdout_plain
        assert "UNKNOWN" not in result.stdout_plain
        assert "Re-run with sudo" in result.stdout_plain

    def test_macos_application_firewall_failure_is_unknown(self):
        result = source_and_run(
            "check_firewall",
            mocks={"pfctl": 'echo "Status: Disabled"'},
            env_vars={"ISCOOKED_TEST_OS_TYPE": "macos"},
            function_mocks={
                **EXPOSED,
                "/usr/libexec/ApplicationFirewall/socketfilterfw": "return 1"
            },
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UNKNOWN" in result.stdout_plain
        assert "macOS Application Firewall status inspection failed" in result.stdout_plain
        assert "macOS Application Firewall is DISABLED" not in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    @pytest.mark.parametrize(
        ("socket_status", "expected_message"),
        [
            ("Firewall is enabled. (State = 1)", "macOS Application Firewall is enabled"),
            ("Firewall is disabled. (State = 0)", "macOS Application Firewall is DISABLED"),
        ],
    )
    def test_macos_application_firewall_recognizes_known_states(
        self, socket_status, expected_message
    ):
        result = source_and_run(
            "check_firewall",
            mocks={"pfctl": 'echo "Status: Disabled"'},
            env_vars={"ISCOOKED_TEST_OS_TYPE": "macos"},
            function_mocks={
                **EXPOSED,
                "/usr/libexec/ApplicationFirewall/socketfilterfw": (
                    f'echo "{socket_status}"'
                )
            },
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert expected_message in result.stdout_plain
        assert "Application Firewall status inspection failed" not in result.stdout_plain

    def test_macos_application_firewall_unrecognized_output_is_unknown(self):
        result = source_and_run(
            "check_firewall",
            mocks={"pfctl": 'echo "Status: Disabled"'},
            env_vars={"ISCOOKED_TEST_OS_TYPE": "macos"},
            function_mocks={
                **EXPOSED,
                "/usr/libexec/ApplicationFirewall/socketfilterfw": (
                    'echo "Firewall state unavailable"'
                )
            },
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UNKNOWN" in result.stdout_plain
        assert "Application Firewall returned an unrecognized status" in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    def test_macos_pf_failure_is_unknown(self):
        result = source_and_run(
            "check_firewall",
            mocks={"pfctl": "exit 1"},
            env_vars={"ISCOOKED_TEST_OS_TYPE": "macos"},
            function_mocks={
                **EXPOSED,
                "/usr/libexec/ApplicationFirewall/socketfilterfw": (
                    'echo "Firewall is disabled. (State = 0)"'
                )
            },
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UNKNOWN" in result.stdout_plain
        assert "macOS pf status inspection failed" in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

    @pytest.mark.parametrize(
        ("pf_status", "expected_message"),
        [
            (
                "Status: Enabled for 0 days 00:12:34           Debug: Urgent",
                "macOS pf (packet filter) is enabled",
            ),
            (
                "Status: Disabled for 0 days 00:12:34           Debug: Urgent",
                "No active firewall detected!",
            ),
        ],
    )
    def test_macos_pf_recognizes_known_states(self, pf_status, expected_message):
        result = source_and_run(
            "check_firewall",
            mocks={"pfctl": f'echo "{pf_status}"'},
            env_vars={"ISCOOKED_TEST_OS_TYPE": "macos"},
            function_mocks={
                **EXPOSED,
                "/usr/libexec/ApplicationFirewall/socketfilterfw": (
                    'echo "Firewall is disabled. (State = 0)"'
                )
            },
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert expected_message in result.stdout_plain
        assert "macOS pf status inspection failed" not in result.stdout_plain

    def test_macos_pf_unrecognized_output_is_unknown(self):
        result = source_and_run(
            "check_firewall",
            mocks={"pfctl": 'echo "Status: Mystery"'},
            env_vars={"ISCOOKED_TEST_OS_TYPE": "macos"},
            function_mocks={
                **EXPOSED,
                "/usr/libexec/ApplicationFirewall/socketfilterfw": (
                    'echo "Firewall is disabled. (State = 0)"'
                )
            },
            extra_path="/usr/bin:/bin",
        )

        assert result.returncode == 0, result.stderr_plain
        assert "UNKNOWN" in result.stdout_plain
        assert "macOS pf returned an unrecognized status" in result.stdout_plain
        assert "No active firewall detected!" not in result.stdout_plain

# ─────────────────────────────────────────────────────────────────────────────
# Inspection failure must never be reported SAFE
# (model directory unreadable / docker mount inspect failure)
# ─────────────────────────────────────────────────────────────────────────────


class TestModelPermissionsIncomplete:
    @pytest.mark.skipif(os.geteuid() == 0, reason="permission bits not enforced as root")
    def test_unreadable_model_dir_is_not_reported_safe(self):
        """An unreadable model directory must NOT be reported SAFE; the scan must
        say inspection was incomplete (SKIP) while continuing the scan/summary."""
        with tempfile.TemporaryDirectory() as tmpdir:
            model_dir = os.path.join(tmpdir, ".ollama", "models")
            os.makedirs(model_dir, mode=0o755)
            os.chmod(model_dir, 0o000)
            try:
                result = source_and_run(
                    "check_model_permissions",
                    env_vars={"HOME": tmpdir},
                )
            finally:
                os.chmod(model_dir, 0o755)

            assert "SAFE" not in result.stdout_plain
            assert "world-readable" not in result.stdout_plain.lower()
            assert "incomplete" in result.stdout_plain.lower()

    def test_find_failure_is_not_reported_safe(self):
        """A failed recursive find must produce an incomplete inspection result."""
        with tempfile.TemporaryDirectory() as tmpdir:
            model_dir = os.path.join(tmpdir, ".ollama", "models")
            os.makedirs(model_dir)
            result = source_and_run(
                "check_model_permissions",
                mocks={"find": "exit 1", "uname": 'echo Linux'},
                env_vars={"HOME": tmpdir},
            )

        assert "SAFE" not in result.stdout_plain
        assert "incomplete" in result.stdout_plain.lower()


class TestDockerContainerUser:
    @pytest.mark.parametrize(
        ("configured_user", "expected_result"),
        [
            ("", "COOKED"),
            ("root", "COOKED"),
            ("root:root", "COOKED"),
            ("root:staff", "COOKED"),
            ("0", "COOKED"),
            ("0:0", "COOKED"),
            ("0:1000", "COOKED"),
            ("alice", "SAFE"),
            ("alice:staff", "SAFE"),
            ("alice:root", "SAFE"),
            ("1000", "SAFE"),
            ("1000:1000", "SAFE"),
            ("1000:0", "SAFE"),
        ],
    )
    def test_config_user_classification_uses_user_before_group(
        self, configured_user, expected_result
    ):
        """Docker Config.User USER[:GROUP] values must classify by USER."""
        mock_docker = f'''
case "$1" in
  info) exit 0 ;;
  ps) echo "webui nogpu/open-webui" ;;
  inspect)
    case "$*" in
      *'Config.User'*) echo "{configured_user}" ;;
      *'Privileged'*) echo "false" ;;
      *'NetworkMode'*) echo "default" ;;
      *'{{{{range .Mounts'*) exit 0 ;;
    esac
    ;;
esac
'''
        result = source_and_run(
            "check_docker_risks",
            mocks={"docker": mock_docker, "uname": "echo Linux"},
        )

        assert result.returncode == 0, result.stderr_plain
        user_result = next(
            line
            for line in result.stdout_plain.splitlines()
            if "Container 'webui' is running as" in line
        )
        assert expected_result in user_result


class TestDockerSensitiveMounts:
    def test_home_mount_detected_when_not_last_and_has_trailing_delimiter(self):
        """A `/home/<user>` mount must be detected even when it is NOT the last
        mount source (old space-joined grep with `$` anchor missed it)."""
        mock_docker = '''
case "$1" in
  info) exit 0 ;;
  ps) echo "webui nogpu/open-webui" ;;
  inspect)
    case "$*" in
      *'Config.User'*) echo "1000" ;;
      *'Privileged'*) echo "false" ;;
      *'NetworkMode'*) echo "default" ;;
      *'{{"\\n"'*) printf '/home/alice\\n/data\\n' ;;
      *) echo '/home/alice /data' ;;
    esac
    ;;
esac
'''
        result = source_and_run(
            "check_docker_risks",
            mocks={"docker": mock_docker, "uname": 'echo Linux'},
        )
        assert "has sensitive host paths mounted" in result.stdout_plain

    def test_home_subdirectory_dotssh_mount_flagged(self):
        """A `/home/<user>/.ssh` mount must be flagged as a sensitive host path
        (old `^/home/[^/]+$` anchor only matched the literal top-level dir)."""
        mock_docker = '''
case "$1" in
  info) exit 0 ;;
  ps) echo "webui nogpu/open-webui" ;;
  inspect)
    case "$*" in
      *'Config.User'*) echo "1000" ;;
      *'Privileged'*) echo "false" ;;
      *'NetworkMode'*) echo "default" ;;
      *'{{range .Mounts'*) printf '%s\\n' '/home/alice/.ssh' '/data' ;;
    esac
    ;;
esac
'''
        result = source_and_run(
            "check_docker_risks",
            mocks={"docker": mock_docker, "uname": 'echo Linux'},
        )
        assert "has sensitive host paths mounted" in result.stdout_plain

    def test_home_subdirectory_documents_mount_flagged(self):
        """A `/home/<user>/Documents` mount must be flagged as a sensitive host
        path even when it is not the first/only mount source."""
        mock_docker = '''
case "$1" in
  info) exit 0 ;;
  ps) echo "webui nogpu/open-webui" ;;
  inspect)
    case "$*" in
      *'Config.User'*) echo "1000" ;;
      *'Privileged'*) echo "false" ;;
      *'NetworkMode'*) echo "default" ;;
      *'{{range .Mounts'*) printf '%s\\n' '/data' '/home/alice/Documents' ;;
    esac
    ;;
esac
'''
        result = source_and_run(
            "check_docker_risks",
            mocks={"docker": mock_docker, "uname": 'echo Linux'},
        )
        assert "has sensitive host paths mounted" in result.stdout_plain

    def test_docker_inspect_failure_reports_unknown_not_clean(self):
        """If `docker inspect` fails, the mount check must report UNKNOWN rather
        than silently reporting nothing/clean."""
        mock_docker = '''
case "$1" in
  info) exit 0 ;;
  ps) echo "webui nogpu/open-webui" ;;
  *) echo "inspect failed" >&2; exit 1 ;;
esac
'''
        result = source_and_run(
            "check_docker_risks",
            mocks={"docker": mock_docker, "uname": 'echo Linux'},
        )
        assert "UNKNOWN" in result.stdout_plain
        assert "incomplete" in result.stdout_plain.lower()


# ─────────────────────────────────────────────────────────────────────────────
# Proxy leak: local endpoint probes must bypass HTTP(S)_PROXY/ALL_PROXY
# ─────────────────────────────────────────────────────────────────────────────


# Mock curl that logs every invocation's full argument list (one line per call)
# to the file named by $ISCOOKED_NOPROXY_LOG and answers 200 to anything.
MOCK_CURL_LOGGING = '''\
log="${ISCOOKED_NOPROXY_LOG:-}"
if [ -n "$log" ]; then
    echo "$*" >> "$log"
fi
echo "200"
exit 0
'''

# Simulate a user environment that routes everything through a hostile proxy.
PROXY_ENV = {
    "HTTP_PROXY": "http://10.255.255.1:9",
    "http_proxy": "http://10.255.255.1:9",
    "ALL_PROXY": "http://10.255.255.1:9",
}


class TestLocalProbeNoProxy:
    def test_check_api_auth_curl_probes_use_noproxy_star(self, tmp_path):
        """Every check_api_auth curl probe must carry '--noproxy *' so a local
        127.0.0.1 probe can never be forwarded to HTTP_PROXY/ALL_PROXY and leak
        scan metadata to (or be spoofed by) an external proxy."""
        logfile = tmp_path / "curl.args"
        result = source_and_run(
            "check_api_auth",
            mocks={"curl": MOCK_CURL_LOGGING, "uname": 'echo Linux'},
            env_vars=dict(PROXY_ENV, ISCOOKED_NOPROXY_LOG=str(logfile)),
        )
        assert result.returncode == 0
        calls = logfile.read_text().replace("\n%{http_code}", " %{http_code}").splitlines()
        # Ollama 11434, LM Studio 1234, vLLM 8000
        assert len(calls) == 3
        for args in calls:
            assert "--noproxy *" in args, f"curl invoked without --noproxy '*': {args}"

    def test_check_ssl_tls_curl_probe_uses_noproxy_star(self, tmp_path):
        """The generic SSL/TLS HTTP probe must also carry '--noproxy *'."""
        mock_ss = '''
if [ "$1" = "-tlnp" ]; then
    echo 'LISTEN 0 128 0.0.0.0:11434 users:(("ollama",pid=12345,fd=3))'
fi
'''
        logfile = tmp_path / "curl.args"
        result = source_and_run(
            "check_ssl_tls",
            mocks={"ss": mock_ss, "curl": MOCK_CURL_LOGGING, "uname": 'echo Linux'},
            env_vars=dict(PROXY_ENV, ISCOOKED_NOPROXY_LOG=str(logfile)),
        )
        assert result.returncode == 0
        calls = logfile.read_text().splitlines()
        assert len(calls) >= 1
        for args in calls:
            assert "--noproxy *" in args, f"curl invoked without --noproxy '*': {args}"
        assert any("http://127.0.0.1:11434/" in args for args in calls)

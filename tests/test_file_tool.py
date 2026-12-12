"""Exercise the file tool using the real project cryptography."""

import getpass
from pathlib import Path

import pytest

import file_tool
from cse242crypto import rsa
from cse242crypto.mac import hmac_sha256
from cse242crypto.modes import cbc_encrypt
from cse242crypto.sha256 import sha256
from file_tool import main

_AES_KEY = bytes(range(16))
_HMAC_KEY = bytes(range(32, 64))


@pytest.fixture(scope="module")
def keypair():
    return rsa.generate_keypair()


def _input_script(monkeypatch, answers, keys=()):
    answers = iter(answers)
    keys = iter(keys)
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    monkeypatch.setattr(file_tool, "getpass", lambda prompt: next(keys))


def test_help(capsys):
    with pytest.raises(SystemExit, match="^0$"):
        main(["--help"])
    assert "path to an existing local file" in capsys.readouterr().out


def test_missing_file(tmp_path, capsys):
    with pytest.raises(SystemExit, match="^2$"):
        main([str(tmp_path / "missing")])
    assert "expected an existing file" in capsys.readouterr().err


def test_existing_file_opens_menu(tmp_path, monkeypatch, capsys):
    source = tmp_path / "input.txt"
    source.write_bytes(b"example")
    _input_script(monkeypatch, ["0"])
    assert main([str(source)]) == 0
    output = capsys.readouterr().out
    assert f"Selected file: {source}" in output
    assert "0. Exit" in output
    assert source.read_bytes() == b"example"


@pytest.mark.parametrize("data", [b"", b"\x00\xff\x80\x00", bytes(range(128))],
                         ids=["empty", "binary", "multiple-blocks"])
def test_file_protection_workflow(tmp_path, keypair, data):
    public, private = keypair
    source = tmp_path / "input.bin"
    source.write_bytes(data)

    encrypted, mac, digest, signature = file_tool._protect_file(
        source, _AES_KEY, _HMAC_KEY, private
    )
    assert [path.name for path in (encrypted, mac, digest, signature)] == [
        "input.bin.enc", "input.bin.hmac", "input.bin.sha256", "input.bin.sig",
    ]
    artifact = encrypted.read_bytes()
    iv, ciphertext = artifact[:16], artifact[16:]
    assert ciphertext == cbc_encrypt(_AES_KEY, iv, data)
    assert file_tool._decrypt(artifact, _AES_KEY) == data

    tag = mac.read_bytes()
    assert len(tag) == 32
    assert tag == hmac_sha256(_HMAC_KEY, data)
    assert file_tool._verify_hmac(data, tag, _HMAC_KEY)
    assert not file_tool._verify_hmac(data + b"x", tag, _HMAC_KEY)
    assert not file_tool._verify_hmac(data, bytes([tag[0] ^ 1]) + tag[1:], _HMAC_KEY)
    assert not file_tool._verify_hmac(data, tag[:-1], _HMAC_KEY)

    assert digest.read_text(encoding="ascii") == sha256(data).hex()
    signed = signature.read_bytes()
    assert len(signed) == 256
    assert rsa.verify(data, signed, public)
    assert not rsa.verify(sha256(data), signed, public)
    assert not rsa.verify(data + b"x", signed, public)
    assert not rsa.verify(data, bytes([signed[0] ^ 1]) + signed[1:], public)
    assert source.read_bytes() == data


@pytest.mark.parametrize("artifact", [b"", bytes(16), bytes(17), bytes(31), bytes(33)])
def test_decrypt_rejects_malformed_artifact(artifact):
    with pytest.raises(ValueError, match="complete CBC blocks"):
        file_tool._decrypt(artifact, _AES_KEY)


def test_decrypt_rejects_invalid_padding():
    # Encrypt a nonempty message. Flip the IV bit that changes the last padding byte to zero.
    artifact = file_tool._encrypt(b"x", _AES_KEY)
    bad_iv = artifact[:15] + bytes([artifact[15] ^ 15])
    with pytest.raises(ValueError, match="invalid PKCS#7 padding"):
        file_tool._decrypt(bad_iv + artifact[16:], _AES_KEY)


@pytest.mark.parametrize(("value", "error"), [
    ("not hex", "must be hexadecimal"),
    ("a0", "must contain exactly 16 bytes"),
    ("", "must contain exactly 16 bytes"),
])
def test_invalid_symmetric_keys(monkeypatch, value, error):
    _input_script(monkeypatch, [], [value])
    with pytest.raises(ValueError, match=error):
        file_tool._prompt_key("AES-128", 16, None, generate=False)


def test_exclusive_outputs_leave_existing_files_intact(tmp_path, keypair):
    source = tmp_path / "input.bin"
    source.write_bytes(b"original")
    existing = tmp_path / "input.bin.hmac"
    existing.write_bytes(b"keep this")
    with pytest.raises(FileExistsError):
        file_tool._protect_file(source, _AES_KEY, _HMAC_KEY, keypair[1])
    assert existing.read_bytes() == b"keep this"
    assert source.read_bytes() == b"original"
    assert set(tmp_path.iterdir()) == {source, existing}


def test_menu_all_in_one_with_generated_session_keys(tmp_path, monkeypatch, capsys):
    source = tmp_path / "file.bin"
    original = bytes(range(48))
    source.write_bytes(original)
    _input_script(monkeypatch, ["10", "5", "", "9", "", "3", "", "0"], ["", "", "", ""])

    assert main([str(source)]) == 0
    output = capsys.readouterr().out
    assert "lost when the program exits" in output
    assert "Generated AES-128 key" in output
    assert "Generated HMAC-SHA256 key" in output
    assert "2048-bit RSA key pair" in output
    assert "HMAC verified." in output
    assert "Signature verified." in output
    assert (tmp_path / "file.bin.enc.dec").read_bytes() == original
    assert source.read_bytes() == original


def test_menu_standalone_operations_with_existing_keys(tmp_path, monkeypatch, capsys):
    source = tmp_path / "input.bin"
    source.write_bytes(b"message")
    _input_script(
        monkeypatch,
        ["invalid", "2", "1", str(tmp_path / "missing"), "1", str(source),
         "2", "4", "5", "", "6", "7", "7", "n", "8", "9", "", "3", "", "0"],
        [_AES_KEY.hex(), _HMAC_KEY.hex(), "", ""],
    )
    assert main([]) == 0
    output = capsys.readouterr().out
    for message in ("Invalid choice. Enter a number from 1 to 10, or 0 to exit.",
                    "Select a file first", "expected an existing file",
                    "HMAC verified.", "Signature verified.", "SHA-256:"):
        assert message in output
    assert _AES_KEY.hex() not in output
    assert _HMAC_KEY.hex() not in output
    assert output.count("RSA key pair is ready") == 1
    assert (tmp_path / "input.bin.enc.dec").read_bytes() == source.read_bytes()


def test_menu_reports_missing_artifact_and_malformed_key(tmp_path, monkeypatch, capsys):
    source = tmp_path / "input.bin"
    source.write_bytes(b"message")
    _input_script(monkeypatch, ["3", "", "2", "0"], ["bad hex"])
    assert main([str(source)]) == 0
    output = capsys.readouterr().out
    assert "expected an existing file" in output
    assert "key must be hexadecimal" in output
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.parametrize(("error", "status", "message"), [
    (EOFError, 0, "End of input"),
    (KeyboardInterrupt, 130, "Interrupted"),
])
def test_menu_exit_signals(monkeypatch, capsys, error, status, message):
    def interrupt(prompt):
        raise error

    monkeypatch.setattr("builtins.input", interrupt)
    assert main([]) == status
    assert message in capsys.readouterr().out



def test_menu_refuses_visible_key_input(tmp_path, monkeypatch, capsys):
    source = tmp_path / "input.bin"
    source.write_bytes(b"message")
    _input_script(monkeypatch, ["2", "0"])
    monkeypatch.setattr(file_tool, "getpass", getpass.fallback_getpass)

    def reject_read(*args, **kwargs):
        pytest.fail("Visible fallback attempted to read a secret")

    monkeypatch.setattr(getpass, "_raw_input", reject_read)
    assert main([str(source)]) == 0
    assert "Hidden key input is unavailable" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == [source]


def _unknown_home(path):
    raise RuntimeError("Could not determine home directory.")


def test_startup_rejects_unknown_home(monkeypatch, capsys):
    monkeypatch.setattr(Path, "expanduser", _unknown_home)
    with pytest.raises(SystemExit, match="^2$"):
        main(["~missing/input.bin"])
    assert "could not expand the home directory" in capsys.readouterr().err


def test_menu_reports_unknown_home_and_continues(monkeypatch, capsys):
    monkeypatch.setattr(Path, "expanduser", _unknown_home)
    _input_script(monkeypatch, ["1", "~missing/input.bin", "0"])
    assert main([]) == 0
    assert "could not expand the home directory" in capsys.readouterr().out


def test_reports_output_that_could_not_be_rolled_back(tmp_path, monkeypatch, capsys):
    first = tmp_path / "first.enc"
    existing = tmp_path / "existing.hmac"
    existing.write_bytes(b"keep me")
    original_unlink = Path.unlink

    def deny_cleanup(path, *args, **kwargs):
        if path == first:
            raise PermissionError("cleanup denied")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", deny_cleanup)
    with pytest.raises(FileExistsError):
        file_tool._write_new_files({first: b"ciphertext", existing: b"tag"})
    assert first.exists()
    assert existing.read_bytes() == b"keep me"
    error = capsys.readouterr().err
    assert f"could not clean up output {first}" in error
    assert "cleanup denied" in error

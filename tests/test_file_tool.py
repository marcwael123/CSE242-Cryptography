"""Exercise the command-line scaffold."""

import pytest

from file_tool import main


def test_help(capsys):
    with pytest.raises(SystemExit, match="^0$"):
        main(["--help"])
    assert "path to an existing local file" in capsys.readouterr().out


def test_missing_file(tmp_path, capsys):
    with pytest.raises(SystemExit, match="^2$"):
        main([str(tmp_path / "missing")])
    assert "expected an existing file" in capsys.readouterr().err


def test_existing_file_reports_pending(tmp_path, capsys):
    source = tmp_path / "input.txt"
    source.write_bytes(b"example")
    with pytest.raises(SystemExit, match="^1$"):
        main([str(source)])
    assert "RSA signing are pending" in capsys.readouterr().err
    assert source.read_bytes() == b"example"


@pytest.mark.skip(reason="File encryption, authentication and signing are pending")
def test_file_protection_workflow():
    raise NotImplementedError

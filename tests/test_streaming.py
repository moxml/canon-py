"""Tests for the streaming canonical digest and canonical writer
(moxml/canon-py#4, canon-rs#18).

``canon.digest_io(file_like, format)`` / ``canon.digest_file(path, format)``
hash the canonical form while the document is read in chunks;
``canon.canonicalize_io(reader, writer, format)`` /
``canon.canonicalize_file(src_path, dst_path, format)`` write the
canonical bytes in chunks. The shared ``streaming_digests`` corpus rows
are driven in ``test_identity.py``; these tests pin the Python API —
file-like objects and bytes content, chunk-boundary independence, the
file-path wrappers and the error surface.
"""

import hashlib
import io
import json
from pathlib import Path

import pytest

import canon


class ChunkedReader:
    """A binary reader that never returns more than ``max_chunk`` bytes."""

    def __init__(self, data, max_chunk):
        self.data = bytes(data)
        self.max_chunk = max_chunk
        self.offset = 0

    def read(self, n=-1):
        if self.offset >= len(self.data):
            return b""
        size = self.max_chunk if n < 0 else min(n, self.max_chunk)
        chunk = self.data[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk


class RecordingReader:
    """A binary reader that records the requested read sizes."""

    def __init__(self, data):
        self.stream = io.BytesIO(data)
        self.sizes = []

    def read(self, n=-1):
        self.sizes.append(n)
        return self.stream.read(n)


class FailingReader:
    def read(self, n=-1):
        raise OSError("boom")


class FailingWriter:
    def write(self, data):
        raise OSError("disk full")


class StringReader:
    def read(self, n=-1):
        return "<r/>"


class NumberReader:
    def read(self, n=-1):
        return 42


class PartialWriter:
    """A writer that accepts at most ``step`` bytes per write call."""

    def __init__(self, step=2):
        self.data = bytearray()
        self.step = step

    def write(self, data):
        piece = bytes(data)[: self.step]
        self.data.extend(piece)
        return len(piece)


class NoneWriter:
    """A writer whose write() returns None."""

    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        self.data.extend(data)
        return None


class FlushWriter:
    def __init__(self):
        self.data = bytearray()
        self.flushes = 0

    def write(self, data):
        self.data.extend(data)
        return len(data)

    def flush(self):
        self.flushes += 1


class ZeroWriter:
    def write(self, data):
        return 0


class NegativeWriter:
    def write(self, data):
        return -1


class BadCountWriter:
    def write(self, data):
        return "all"


# -- defaults and docstrings ---------------------------------------------


def test_default_chunk_size_is_the_ruby_constant():
    assert canon.DEFAULT_CHUNK_SIZE == 65_536


def test_streaming_functions_carry_docstrings():
    for name in ("digest_io", "digest_file", "canonicalize_io", "canonicalize_file"):
        docstring = getattr(canon, name).__doc__
        assert docstring and docstring.strip()


# -- streaming digest: formats and parity --------------------------------


@pytest.mark.parametrize(
    "format_name,content",
    [
        ("xml", '<r b="2" a="1"><a>1</a></r>'),
        ("json", '{"b":2,"a":[1,2],"c":{"d":"e"}}'),
        ("yaml", "b: 2\na: [1, 2]\n"),
        ("html", "<p>hi</p>"),
    ],
)
def test_digest_io_matches_the_in_memory_digest(format_name, content):
    digest = canon.digest_io(content, format_name)
    assert digest == canon.canonical_digest(format_name, content)
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


def test_digest_io_accepts_file_like_and_bytes_content():
    content = '{"a":1,"b":[true,null]}'
    expected = canon.canonical_digest("json", content)
    assert canon.digest_io(content, "json") == expected
    assert canon.digest_io(content.encode("utf-8"), "json") == expected
    assert canon.digest_io(bytearray(content.encode("utf-8")), "json") == expected
    assert canon.digest_io(io.BytesIO(content.encode("utf-8")), "json") == expected


def test_digest_io_accepts_a_file_object(tmp_path):
    path = tmp_path / "doc.json"
    path.write_text('{"a":1,"b":[true,null]}', encoding="utf-8")
    with open(path, "rb") as handle:
        assert canon.digest_io(handle, "json") == canon.digest_file(path, "json")


def test_digest_io_is_format_name_case_insensitive():
    assert canon.digest_io("<r/>", "XML") == canon.digest_io("<r/>", "xml")


@pytest.mark.parametrize(
    "format_name,content",
    [
        ("xml", "<r>café — naïve 😀</r>"),
        ("json", '{"é":"日本語 ✓ 😀","b":[1,2,3]}'),
        ("yaml", 'é: "日本語 ✓ 😀"\n'),
    ],
)
def test_chunk_boundaries_do_not_change_the_digest(format_name, content):
    expected_bytes = canon.canonical_form(format_name, content)
    expected_digest = canon.canonical_digest(format_name, content)
    for size in (1, 2, 3, 7, 64):
        reader = ChunkedReader(content.encode("utf-8"), size)
        assert canon.digest_io(reader, format_name) == expected_digest
        out = bytearray()
        canon.canonicalize_io(
            ChunkedReader(content.encode("utf-8"), size), out, format_name
        )
        assert out.decode("utf-8") == expected_bytes
    # A reader that splits below the requested chunk size still agrees
    # with an explicit chunk_size.
    for chunk_size in (1, 3, 5):
        reader = ChunkedReader(content.encode("utf-8"), 1)
        assert (
            canon.digest_io(reader, format_name, chunk_size=chunk_size)
            == expected_digest
        )


def test_chunk_size_controls_the_read_requests():
    reader = RecordingReader(b'{"a":1}')
    canon.digest_io(reader, "json")
    assert reader.sizes[0] == canon.DEFAULT_CHUNK_SIZE

    reader = RecordingReader(b'{"a":1}')
    assert canon.digest_io(reader, "json", chunk_size=3) == canon.canonical_digest(
        "json", '{"a":1}'
    )
    assert reader.sizes == [3, 3, 3, 3]


# -- digest_file ---------------------------------------------------------


@pytest.mark.parametrize(
    "format_name,content",
    [
        ("xml", '<r b="2" a="1"><a>1</a></r>'),
        ("json", '{"a":1,"b":[true,null]}'),
        ("yaml", "b: 2\na: [1, 2]\n"),
    ],
)
def test_digest_file_matches_digest_io(tmp_path, format_name, content):
    path = tmp_path / "doc"
    path.write_bytes(content.encode("utf-8"))
    expected = canon.canonical_digest(format_name, content)
    assert canon.digest_file(path, format_name) == expected
    assert canon.digest_file(str(path), format_name) == expected
    assert canon.digest_file(path, format_name, chunk_size=2) == expected


def test_digest_file_missing_path_is_a_file_not_found_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        canon.digest_file(tmp_path / "missing.xml", "xml")


def test_digest_file_refuses_non_path_arguments(tmp_path):
    with pytest.raises(TypeError):
        canon.digest_file(42, "xml")


# -- canonicalize_io -----------------------------------------------------


@pytest.mark.parametrize(
    "format_name,content",
    [
        ("xml", '<r b="2" a="1"><a>1</a></r>'),
        ("json", '{"b":2,"a":[1,2]}'),
        ("yaml", "b: 2\na: [1, 2]\n"),
        ("html", "<p>hi</p>"),
    ],
)
def test_canonicalize_io_writes_the_canonical_bytes(format_name, content):
    expected = canon.canonical_form(format_name, content)
    sink = io.BytesIO()
    assert canon.canonicalize_io(content, sink, format_name) is None
    assert sink.getvalue().decode("utf-8") == expected

    sink = io.BytesIO()
    canon.canonicalize_io(io.BytesIO(content.encode("utf-8")), sink, format_name)
    assert sink.getvalue().decode("utf-8") == expected

    collected = bytearray()
    canon.canonicalize_io(content.encode("utf-8"), collected, format_name)
    assert collected.decode("utf-8") == expected


def test_canonicalize_io_with_comments_keeps_xml_comments():
    content = "<r><!-- c --><a/></r>"
    dropped = bytearray()
    canon.canonicalize_io(content, dropped, "xml")
    assert dropped.decode("utf-8") == "<r><a></a></r>"
    kept = bytearray()
    canon.canonicalize_io(content, kept, "xml", with_comments=True)
    assert kept.decode("utf-8") == canon.canonical_form(
        "xml", content, with_comments=True
    )
    assert kept.decode("utf-8") == "<r><!-- c --><a></a></r>"


def test_canonicalize_io_writes_partial_and_none_writers():
    content = '{"b":2,"a":1}'
    expected = canon.canonical_form("json", content)

    partial = PartialWriter(step=2)
    canon.canonicalize_io(content, partial, "json")
    assert partial.data.decode("utf-8") == expected

    sink = NoneWriter()
    canon.canonicalize_io(content, sink, "json")
    assert sink.data.decode("utf-8") == expected


def test_canonicalize_io_flushes_the_writer(tmp_path):
    content = '{"a":1}'
    expected = canon.canonical_form("json", content)
    writer = FlushWriter()
    canon.canonicalize_io(content, writer, "json")
    assert bytes(writer.data).decode("utf-8") == expected
    assert writer.flushes >= 1

    path = tmp_path / "out.json"
    with open(path, "wb") as handle:
        canon.canonicalize_io(content, handle, "json")
        assert path.read_bytes().decode("utf-8") == expected


# -- canonicalize_file ---------------------------------------------------


@pytest.mark.parametrize(
    "format_name,content",
    [
        ("xml", '<r b="2" a="1"><a>1</a></r>'),
        ("json", '{"b":2,"a":[1,2]}'),
        ("yaml", "b: 2\na: [1, 2]\n"),
    ],
)
def test_canonicalize_file_writes_the_canonical_bytes(tmp_path, format_name, content):
    src = tmp_path / "src"
    src.write_bytes(content.encode("utf-8"))
    dst = tmp_path / "dst"
    assert canon.canonicalize_file(src, dst, format_name) is None
    assert dst.read_text(encoding="utf-8") == canon.canonical_form(
        format_name, content
    )
    assert (
        canon.canonicalize_file(str(src), str(dst), format_name, chunk_size=2) is None
    )
    assert dst.read_text(encoding="utf-8") == canon.canonical_form(
        format_name, content
    )


def test_canonicalize_file_truncates_the_destination(tmp_path):
    src = tmp_path / "src.xml"
    src.write_text("<r/>", encoding="utf-8")
    dst = tmp_path / "dst.xml"
    dst.write_text("x" * 1000, encoding="utf-8")
    canon.canonicalize_file(src, dst, "xml")
    assert dst.read_text(encoding="utf-8") == "<r></r>"


def test_canonicalize_file_with_comments(tmp_path):
    src = tmp_path / "src.xml"
    src.write_text("<r><!-- c --><a/></r>", encoding="utf-8")
    dst = tmp_path / "dst.xml"
    canon.canonicalize_file(src, dst, "xml", with_comments=True)
    assert dst.read_text(encoding="utf-8") == "<r><!-- c --><a></a></r>"


def test_canonicalize_file_reports_file_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        canon.canonicalize_file(tmp_path / "missing.xml", tmp_path / "out.xml", "xml")
    src = tmp_path / "src.xml"
    src.write_text("<r/>", encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        canon.canonicalize_file(src, tmp_path / "no-dir" / "out.xml", "xml")
    with pytest.raises(TypeError):
        canon.canonicalize_file(42, tmp_path / "out.xml", "xml")


# -- error paths ---------------------------------------------------------


def test_streaming_refuses_unsupported_formats():
    for call in (
        lambda: canon.digest_io("{}", "string"),
        lambda: canon.canonicalize_io("{}", bytearray(), "string"),
    ):
        with pytest.raises(ValueError, match="Unsupported format"):
            call()
    with pytest.raises(ValueError, match="Unsupported format"):
        canon.digest_file("x", "bogus")


def test_streaming_accepts_toml():
    document = "b = 2\na = 1\n"
    digest = canon.digest_io(document, "toml")
    assert digest == canon.canonical_digest("toml", document)
    out = bytearray()
    canon.canonicalize_io(document, out, "toml")
    assert bytes(out) == canon.canonical_form("toml", document).encode("utf-8")


def test_streaming_refusals_are_value_errors():
    with pytest.raises(ValueError, match='duplicate key "a"'):
        canon.digest_io('{"a":1,"a":2}', "json")
    with pytest.raises(ValueError, match="Relative namespace URI"):
        canon.digest_io('<r xmlns:e="relative"><e:a/></r>', "xml")
    with pytest.raises(ValueError):
        canon.digest_io("<r>", "xml")
    with pytest.raises(ValueError):
        canon.digest_io("a: [1, 2\n", "yaml")
    with pytest.raises(ValueError, match='duplicate key "a"'):
        canon.canonicalize_io('{"a":1,"a":2}', bytearray(), "json")
    with pytest.raises(ValueError):
        canon.digest_io(b"", "json")


def test_streaming_reader_failures_propagate():
    with pytest.raises(OSError, match="boom"):
        canon.digest_io(FailingReader(), "xml")
    with pytest.raises(OSError, match="boom"):
        canon.canonicalize_io(FailingReader(), bytearray(), "xml")


def test_streaming_writer_failures_propagate():
    with pytest.raises(OSError, match="disk full"):
        canon.canonicalize_io('{"a":1}', FailingWriter(), "json")
    with pytest.raises(OSError, match="no bytes"):
        canon.canonicalize_io('{"a":1}', ZeroWriter(), "json")
    with pytest.raises(OSError, match="negative"):
        canon.canonicalize_io('{"a":1}', NegativeWriter(), "json")
    with pytest.raises(TypeError, match="number of bytes"):
        canon.canonicalize_io('{"a":1}', BadCountWriter(), "json")


def test_streaming_argument_types_are_validated():
    with pytest.raises(TypeError, match="binary file-like"):
        canon.digest_io(42, "xml")
    with pytest.raises(TypeError, match="binary file-like"):
        canon.digest_io(None, "xml")
    with pytest.raises(TypeError, match="binary mode"):
        canon.digest_io(io.StringIO("<r/>"), "xml")
    with pytest.raises(TypeError, match="binary mode"):
        canon.digest_io(StringReader(), "xml")
    with pytest.raises(TypeError, match="must return bytes"):
        canon.digest_io(NumberReader(), "xml")
    with pytest.raises(TypeError, match="binary file-like"):
        canon.canonicalize_io("{}", 42, "json")
    with pytest.raises(TypeError, match="binary file-like"):
        canon.canonicalize_io(42, bytearray(), "json")
    with pytest.raises(TypeError, match="binary mode"):
        canon.canonicalize_io(io.StringIO("{}"), bytearray(), "json")
    with pytest.raises(TypeError, match="must return bytes"):
        canon.canonicalize_io(NumberReader(), bytearray(), "json")


def test_chunk_size_is_validated():
    for bad in (0, -1, -1024):
        with pytest.raises(ValueError, match="chunk_size"):
            canon.digest_io("{}", "json", chunk_size=bad)
        with pytest.raises(ValueError, match="chunk_size"):
            canon.canonicalize_io("{}", bytearray(), "json", chunk_size=bad)
    with pytest.raises(TypeError):
        canon.digest_io("{}", "json", chunk_size="64")
    with pytest.raises(TypeError):
        canon.canonicalize_io("{}", bytearray(), "json", chunk_size=1.5)


def test_streaming_digest_matches_sha256_of_canonicalize_io():
    for format_name, content in [
        ("xml", '<r b="2" a="1">café</r>'),
        ("json", '{"b":2,"a":[1,2]}'),
        ("yaml", "b: 2\na: [1, 2]\n"),
        ("html", "<p>hi</p>"),
    ]:
        out = bytearray()
        canon.canonicalize_io(content, out, format_name)
        assert hashlib.sha256(bytes(out)).hexdigest() == canon.digest_io(
            content, format_name
        )

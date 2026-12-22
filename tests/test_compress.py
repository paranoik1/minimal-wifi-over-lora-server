from pathlib import Path

import pytest

from core.compress import CompressionManager


BASE_DIR = Path(__file__).parent
DICT_DIR = BASE_DIR.parent / "src/dicts"

DICT_FILES = sorted(DICT_DIR.glob("*.zdict"))

RESPONSE_FILES = [
    "response_test.md",
    "response_test2.md",
]
CHUNK_SIZE = 220


def split_chunks(data: bytes, chunk_size: int) -> list[bytes]:
    return [
        data[i : i + chunk_size]
        for i in range(0, len(data), chunk_size)
    ]


@pytest.mark.parametrize("response_name", RESPONSE_FILES)
def test_compare_markdown_dictionary_versions(response_name):
    response_text = Path(BASE_DIR / response_name).read_text()
    response = response_text.encode("cp1251", "xmlcharrefreplace")
    chunks = split_chunks(response, CHUNK_SIZE)

    results = {}

    for dict_path in DICT_FILES:
        compressor = CompressionManager(dict_path=str(dict_path))

        compressed_chunks = [compressor.compress(chunk) for chunk in chunks]

        # Убеждаемся, что каждый сжатый чанк корректно распаковывается.
        restored = b"".join(
            compressor.decompress_frames(chunk) for chunk in compressed_chunks
        )
        assert restored == response, (
            f"Ошибка распаковки со словарём {dict_path.name}"
        )

        compressed_size = sum(map(len, compressed_chunks))
        results[dict_path.name] = compressed_size

    print(f"\n{response_name}: {len(response)} байт, чанков: {len(chunks)}")
    for dict_name, size in results.items():
        ratio = size / len(response) if response else 0
        print(f"  {dict_name}: {size} байт, {ratio:.1%} от исходного размера")

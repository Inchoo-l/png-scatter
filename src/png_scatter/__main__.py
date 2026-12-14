"""Hide encrypted files in PNGs or sign images for public verification."""

import argparse
import getpass
import hashlib
import hmac
import secrets
import struct
import sys
import tempfile
import zlib
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

from .provenance import add_signature_commands


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
LEGACY_FORMAT = b"png-scatter-v1"
FORMAT = b"png-scatter-v2"
SALT_BYTES = 16
TAG_BYTES = 16
SALT_BITS = SALT_BYTES * 8
HEADER = struct.Struct(">QI")  # ciphertext length, carrier count
HEADER_BYTES = HEADER.size + TAG_BYTES
FIRST_IMAGE_OVERHEAD = SALT_BITS + HEADER_BYTES * 8
HEADER_NONCE = bytes(12)
PAYLOAD_NONCE = (1).to_bytes(12, "big")
RANDOM_WORDS = struct.Struct(">8Q")
MAX_NOISE_BYTES = 256
DEFAULT_OUTPUT = Path("encoded")


def password_key(password, salt, length):
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=2**16, r=8, p=1,
        maxmem=128 * 1024**2, dklen=length,
    )


def derive_keys(password, salt):
    keys = password_key(password, salt, 64)
    return AESGCM(keys[:32]), keys[32:]


@contextmanager
def open_png(path):
    with path.open("rb") as source:
        header = source.read(26)
        if (
            len(header) != 26
            or header[:8] != PNG_SIGNATURE
            or header[12:16] != b"IHDR"
            or header[24] != 8
            or header[25] not in (2, 6)
        ):
            raise ValueError(f"An 8-bit RGB or RGBA PNG is required: {path}")
        source.seek(0)
        with Image.open(source, formats=["PNG"]) as image:
            if getattr(image, "is_animated", False):
                raise ValueError(f"Animated PNGs are unsupported: {path}")
            if "transparency" in image.info:
                raise ValueError(f"Convert RGB PNGs that use a transparency color to RGBA: {path}")
            yield image


def named_carriers(paths, output):
    used_names = {entry.name.casefold() for entry in output.iterdir()} if output.exists() else set()
    for path in paths:
        name = f"{path.stem}.png"
        number = 2
        while name.casefold() in used_names:
            name = f"{path.stem} ({number}).png"
            number += 1
        used_names.add(name.casefold())
        yield path, name


def carrier_layout(named_paths, format_id):
    layout = []
    for path, name in named_paths:
        with open_png(path) as image:
            layout.append((path, name, image.width * image.height * 3))
    if format_id == FORMAT:
        layout.sort(key=lambda entry: (entry[2] < FIRST_IMAGE_OVERHEAD, entry[1].casefold(), entry[1]))
    path, name, bits = layout[0]
    if bits < FIRST_IMAGE_OVERHEAD:
        raise ValueError("The first PNG is too small to hold the header")
    layout[0] = (path, name, bits - FIRST_IMAGE_OVERHEAD)
    return layout


def positions(key, index, start, end, domain):
    """Yield each RGB channel position at most once, in a keyed random order."""
    count = end - start
    if not count:
        return
    used = bytearray((count + 7) // 8)
    limit = (1 << 64) - ((1 << 64) % count)
    seed = domain + b"/positions/" + struct.pack(">I", index)
    emitted = 0
    counter = 0
    while emitted < count:
        block = hmac.digest(key, seed + struct.pack(">Q", counter), "sha512")
        counter += 1
        for word in RANDOM_WORDS.unpack(block):
            if word >= limit:
                continue
            position = word % count
            byte_index, bit_index = divmod(position, 8)
            mask = 1 << bit_index
            if used[byte_index] & mask:
                continue
            used[byte_index] |= mask
            emitted += 1
            yield start + position
            if emitted == count:
                return


def channel_offsets(pixel_positions, mode):
    if mode == "RGBA":
        return (position + position // 3 for position in pixel_positions)
    return iter(pixel_positions)


def write_bytes(pixels, offsets, data):
    for value in data:
        for shift in range(7, -1, -1):
            offset = next(offsets)
            pixels[offset] = (pixels[offset] & 0xFE) | ((value >> shift) & 1)


def read_bytes(pixels, offsets, length):
    result = bytearray(length)
    for index in range(length):
        value = 0
        for _ in range(8):
            value = (value << 1) | (pixels[next(offsets)] & 1)
        result[index] = value
    return bytes(result)


def balanced_noise(length):
    """Sample a bit string uniformly from strings with equally many ones and zeros."""
    noise = bytearray(length)
    for bit in secrets.SystemRandom().sample(range(length * 8), length * 4):
        noise[bit // 8] |= 1 << (bit % 8)
    return noise


def chunk_sizes(available_bits, length):
    available_bytes = [bits // 8 for bits in available_bits]
    total = sum(available_bytes)
    if length > total:
        raise ValueError(f"Insufficient PNG capacity: need {length:,} bytes but only {total:,} are available")
    capacity_so_far = 0
    assigned = 0
    for capacity in available_bytes:
        capacity_so_far += capacity
        through_here = length * capacity_so_far // total
        yield through_here - assigned
        assigned = through_here


def first_salt_positions(image, password, format_id):
    if format_id == LEGACY_FORMAT:
        return range(SALT_BITS)
    dimensions = struct.pack(">II", *image.size)
    domain = FORMAT + b"/salt"
    key = password_key(password, domain + dimensions, 32)
    return tuple(islice(positions(key, 0, 0, image.width * image.height * 3, domain), SALT_BITS))


def image_offsets(image, key, index, expected_bits, format_id, reserved=()):
    end = image.width * image.height * 3
    overhead = FIRST_IMAGE_OVERHEAD if index == 0 else 0
    if end - overhead != expected_bits:
        raise ValueError("PNG dimensions changed during processing")
    start = SALT_BITS if index == 0 and format_id == LEGACY_FORMAT else 0
    slots = positions(key, index, start, end, format_id)
    if reserved and format_id == FORMAT:
        reserved_slots = frozenset(reserved)
        slots = (slot for slot in slots if slot not in reserved_slots)
    return channel_offsets(slots, image.mode)


def publish_images(staged_output, destinations):
    published = []
    try:
        for destination in destinations:
            destination.hardlink_to(staged_output / destination.name)
            published.append(destination)
    except BaseException:
        for destination in published:
            destination.unlink(missing_ok=True)
        raise


def encode(source, paths, output, password):
    if output.exists() and not output.is_dir():
        raise NotADirectoryError(f"Output must be a directory: {output}")
    salt = secrets.token_bytes(SALT_BYTES)
    cipher, position_key = derive_keys(password, salt)
    compressed = zlib.compress(source.read_bytes())
    header = HEADER.pack(len(compressed) + TAG_BYTES, len(paths))
    encrypted_header = cipher.encrypt(HEADER_NONCE, header, FORMAT)
    ciphertext = cipher.encrypt(PAYLOAD_NONCE, compressed, FORMAT + header)
    layout = carrier_layout(named_carriers(paths, output), FORMAT)
    sizes = list(chunk_sizes([bits for _, _, bits in layout], len(ciphertext)))
    destinations = [output / name for _, name, _ in layout]

    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".png-scatter-") as staging:
        staged_output = Path(staging) / "images"
        staged_output.mkdir()
        cursor = 0
        for index, ((path, name, bits), size) in enumerate(zip(layout, sizes, strict=True)):
            with open_png(path) as image:
                pixels = bytearray(image.tobytes())
                salt_slots = ()
                if index == 0:
                    salt_slots = first_salt_positions(image, password, FORMAT)
                    salt_offsets = channel_offsets(salt_slots, image.mode)
                    write_bytes(pixels, salt_offsets, salt)
                offsets = image_offsets(image, position_key, index, bits, FORMAT, salt_slots)
                if index == 0:
                    write_bytes(pixels, offsets, encrypted_header)
                write_bytes(pixels, offsets, ciphertext[cursor:cursor + size])
                cursor += size
                noise_size = min(MAX_NOISE_BYTES, size, bits // 8 - size)
                write_bytes(pixels, offsets, balanced_noise(noise_size))
                with Image.frombytes(image.mode, image.size, bytes(pixels)) as result:
                    result.save(staged_output / name)
        if output.exists():
            publish_images(staged_output, destinations)
        else:
            try:
                staged_output.rename(output)
            except FileExistsError:
                publish_images(staged_output, destinations)
    return destinations


def recover(paths, password, format_id):
    layout = carrier_layout(((path, path.name) for path in paths), format_id)
    first_path, _, first_bits = layout[0]
    with open_png(first_path) as image:
        pixels = image.tobytes()
        salt_slots = first_salt_positions(image, password, format_id)
        salt_offsets = channel_offsets(salt_slots, image.mode)
        salt = read_bytes(pixels, salt_offsets, SALT_BYTES)
        cipher, position_key = derive_keys(password, salt)
        offsets = image_offsets(image, position_key, 0, first_bits, format_id, salt_slots)
        encrypted_header = read_bytes(pixels, offsets, HEADER_BYTES)
        header = cipher.decrypt(HEADER_NONCE, encrypted_header, format_id)
        length, count = HEADER.unpack(header)
        if count != len(paths) or length <= TAG_BYTES:
            raise ValueError("PNG count or ciphertext length does not match. Supply only PNGs saved during the same run")
        sizes = list(chunk_sizes([bits for _, _, bits in layout], length))
        ciphertext = bytearray(read_bytes(pixels, offsets, sizes[0]))

    for index in range(1, count):
        path, _, bits = layout[index]
        with open_png(path) as image:
            offsets = image_offsets(image, position_key, index, bits, format_id)
            ciphertext.extend(read_bytes(image.tobytes(), offsets, sizes[index]))
    return cipher.decrypt(PAYLOAD_NONCE, bytes(ciphertext), format_id + header)


def write_restored(compressed, output):
    """Only publish a complete, authenticated, single zlib stream."""
    block_size = 1024 * 1024
    stream = zlib.decompressobj()
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".png-scatter-") as staging:
        staged_file = Path(staging) / "decoded"
        with staged_file.open("wb") as target:
            for start in range(0, len(compressed), block_size):
                if stream.eof:
                    raise ValueError("Unexpected data after compressed file")
                chunk = compressed[start:start + block_size]
                while chunk:
                    target.write(stream.decompress(chunk, block_size))
                    if stream.unused_data:
                        raise ValueError("Unexpected data after compressed file")
                    chunk = stream.unconsumed_tail
            if not stream.eof:
                raise ValueError("Incomplete compressed file")
        output.hardlink_to(staged_file)


def decode(inputs, output, password):
    if output.exists():
        raise FileExistsError(f"Output file already exists: {output}")
    paths = [inputs] if isinstance(inputs, Path) else inputs
    if len(paths) == 1 and paths[0].is_dir():
        paths = [path for path in paths[0].iterdir() if path.suffix.lower() == ".png" and path.is_file()]
    if not paths:
        raise ValueError("No PNGs found to restore from")
    sorted_paths = sorted(paths, key=lambda path: path.name)
    if all(
        path.name == f"part-{index:010d}.png" for index, path in enumerate(sorted_paths, start=1)
    ):
        try:
            compressed = recover(sorted_paths, password, LEGACY_FORMAT)
        except (ValueError, InvalidTag):
            compressed = recover(paths, password, FORMAT)
    else:
        compressed = recover(paths, password, FORMAT)
    write_restored(compressed, output)


def find_input(path, fallback):
    if path.parent == Path(".") and not path.exists():
        return fallback / path
    return path


def find_output_image(path):
    if path.parent == Path(".") and (DEFAULT_OUTPUT / path).is_file():
        return DEFAULT_OUTPUT / path
    return path


def read_password(prompt):
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.readline().rstrip("\r\n")


def main():
    parser = argparse.ArgumentParser(prog="png-scatter", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    encode_parser = subparsers.add_parser("hide", aliases=["encode"], help="Encrypt a file and hide it in PNGs")
    encode_parser.add_argument("file", type=Path)
    encode_parser.add_argument("png", type=Path, nargs="+")
    encode_parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT, help="Output folder (default: encoded)")
    decode_parser = subparsers.add_parser("decode", help="Restore a file from PNGs or a folder")
    decode_parser.add_argument("input", type=Path, nargs="+", help="PNG folder, or PNGs from the same run")
    decode_parser.add_argument("-o", "--output", type=Path, required=True, help="New path for the restored file")
    restore_parser = subparsers.add_parser("restore", help="Restore a file from PNGs")
    restore_parser.add_argument("output", type=Path, help="New path for the restored file")
    restore_parser.add_argument("input", type=Path, nargs="+", help="PNGs from the same run")
    add_signature_commands(subparsers)
    args = parser.parse_args()
    encoding = args.command in ("encode", "hide")
    try:
        if hasattr(args, "signature_command"):
            args.signature_command(args, read_password)
            return
        if encoding:
            downloads = Path.home() / "Downloads"
            source = find_input(args.file, downloads)
            if not source.is_file():
                raise FileNotFoundError(f"Input file not found: {source}")
            carriers = [find_input(path, downloads) for path in args.png]
            for carrier in carriers:
                if not carrier.is_file():
                    raise FileNotFoundError(f"Carrier PNG not found: {carrier}")
        password = read_password("Password: ")
        if not password:
            raise ValueError("Enter a password")
        if encoding:
            if read_password("Confirm password: ") != password:
                raise ValueError("Passwords do not match")
            saved_paths = encode(source, carriers, args.output, password)
        else:
            inputs = args.input
            if args.command == "restore":
                inputs = [find_output_image(path) for path in inputs]
            decode(inputs, args.output, password)
            saved_paths = [args.output]
    except InvalidTag:
        parser.exit(1, "Error: Wrong password or modified PNG\n")
    except (OSError, ValueError, EOFError, zlib.error, Image.DecompressionBombError) as error:
        parser.exit(1, f"Error: {error}\n")
    except KeyboardInterrupt:
        parser.exit(130, "\nCancelled\n")
    for path in saved_paths:
        print(f"Saved: {path}")


if __name__ == "__main__":
    main()

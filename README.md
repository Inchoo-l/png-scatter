# PNG Scatter

A command-line tool that hides encrypted files in PNG images and signs images for public verification. Requires Python 3.10 or later.

## Install

```sh
pipx install git+https://github.com/Inchoo-l/png-scatter.git
```

If you already use a virtual environment, use `python -m pip install git+https://github.com/Inchoo-l/png-scatter.git` inside it. Both commands install from GitHub. To install from a local clone, run `python -m pip install .` from its root.

## Quick start

```sh
png-scatter hide secret.zip photo.png
png-scatter restore restored.zip photo.png
```

`hide` asks for the password twice and saves the images in `encoded/` under the current directory. If an output name already exists, it adds a number, such as `photo (2).png`. To restore the file, pass the image name printed by `hide` and enter the same password. Put filenames containing spaces in quotes.

`secret.zip` is the file to hide; `photo.png` is the image that carries it. Use paths to your own files. When you give `hide` only a filename, it looks in the current directory first, then in your `Downloads` folder.

### Split a file across multiple images

If you used multiple images, pass every PNG created during that run.

```sh
png-scatter hide secret.zip photo1.png photo2.png -o output
png-scatter restore restored.zip output/photo1.png output/photo2.png
```

If the folder contains only PNGs from that run, you can also use `png-scatter decode output -o restored.zip`.

## Try the sample

| Original image | Image containing the sample message |
| --- | --- |
| ![Original sunset illustration](examples/original.png) | ![The same sunset with an embedded message](examples/encoded.png) |

From the repository root, run:

```sh
png-scatter restore recovered.txt examples/encoded.png
```

Enter the public demo password `png-scatter-demo`. The recovered file contains `Hello from PNG Scatter!`

## Sign an image

```sh
png-scatter keygen artist
png-scatter sign photo.png --key artist.private.pem --author "Artist Name"
png-scatter verify photo.png --key artist.public.pem
```

`keygen` creates a password-encrypted Ed25519 private key and a public key. `sign` creates `photo.png.sig.json` without changing the image. Share the image and signature file. Keep the private key secret, and publish the public key or its SHA-256 fingerprint through a channel that people already trust belongs to you.

Anyone with the trusted public key can check that the key holder signed the exact image bytes and the stated author label. The label is a signed claim; the signature alone does not establish who created the image, who holds the copyright, or when it was made. Resizing, conversion, or metadata edits can change the file bytes and invalidate the signature. If you also hide data in the image, sign the final PNG you plan to distribute.

## How it works

1. Compresses the input file and encrypts it with AES-256-GCM using a key derived from the password with scrypt.
2. Embeds the salt, encrypted header, and ciphertext at positions that can be reproduced using the password.
3. Adds a small amount of padding with equal numbers of 0 and 1 bits when space is available.

Supports non-animated 8-bit RGB and RGBA PNGs and preserves alpha values. Resizing or converting to JPEG can change pixel values and prevent recovery. Statistical analysis may still detect embedded data.

The CLI can restore v1 and v2 PNGs created by earlier Python and Node.js versions. It saves new images in the v2 format.

# PNG Scatter

A command-line tool that hides encrypted files in PNG images and signs images for public verification. Requires Python 3.10 or later.

## Web app

[Open PNG Scatter in your browser](https://png-scatter.vercel.app/)

The Japanese browser UI runs verification, encrypted PEM key generation, signing, and single-PNG v2 hiding and restoration locally. It uses Web Crypto and requires a modern browser with Ed25519 support over HTTPS or localhost. Use the CLI for Open-IRIS, multi-image operations, and legacy files.

Run `npm ci` and `npm run dev` with Node.js 22.12+ to develop locally. `npm run build` produces the static site in `dist/`.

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

### Verify the signed sample

From the repository root, run this command without a password or Open-IRIS:

```sh
png-scatter verify examples/encoded.png --key examples/demo.public.pem
```

It checks [the signature](examples/encoded.png.sig.json) against the exact bytes of [the final PNG](examples/encoded.png). Expect `Valid signature` and the label `PNG Scatter demo`. The [demo public key](examples/demo.public.pem) has this SHA-256 fingerprint:

```text
5e5c5e72d2e75439810bb2487a9204e65b721ef3fe6ca87069c02cad85bfde1f
```

To see a failure, try the same signature on the original, visually similar PNG:

```sh
png-scatter verify examples/original.png --key examples/demo.public.pem -s examples/encoded.png.sig.json
```

The demo key and image come from the same repository. This tests the workflow, not the author's identity.

## Sign an image

```sh
png-scatter keygen artist
png-scatter sign photo.png --key artist.private.pem --author "Artist Name"
png-scatter verify photo.png --key artist.public.pem
```

`keygen` creates a password-encrypted Ed25519 private key and a public key. `sign` creates `photo.png.sig.json` without changing the image. Share the image and signature file. Keep the private key secret, and publish the public key or its SHA-256 fingerprint through a channel that people already trust belongs to you.

Anyone with the trusted public key can check that the key holder signed the exact image bytes and the stated author label. The label is a signed claim; the signature alone does not establish who created the image, who holds the copyright, or when it was made. Resizing, conversion, or metadata edits can change the file bytes and invalidate the signature. If you also hide data in the image, sign the final PNG you plan to distribute.

### Optional local iris check (experimental)

Only the signer needs [Open-IRIS](https://github.com/worldcoin/open-iris). Use a separate Python 3.11 environment because Open-IRIS pins older dependencies, including a deprecated OpenCV build. The first run downloads a segmentation model (~56 MB) from Hugging Face. On Windows use a short environment path to avoid model-cache path length errors.

From a local clone on Windows (PowerShell):

```powershell
py -3.11 -m venv "$HOME\.ps-iris"
& "$HOME\.ps-iris\Scripts\python.exe" -m pip install ".[iris]"
& "$HOME\.ps-iris\Scripts\png-scatter.exe" keygen artist-ir --iris enrollment.png --eye left
& "$HOME\.ps-iris\Scripts\png-scatter.exe" sign photo.png --key artist-ir.private.iris --author "Artist Name" --iris probe.png
& "$HOME\.ps-iris\Scripts\png-scatter.exe" verify photo.png --key artist-ir.public.pem
```

Use infrared images of the same eye (`left` or `right`) for enrollment and signing. The CLI generates a random Ed25519 key and encrypts it and the reference template together with a password using scrypt and AES-GCM. Keep the `.private.iris` file and both eye images private. Neither the signed image, signature nor public key contains the template. The CLI checks the password and compares the probe locally before signing; standard PEM keys have no iris check.

This is a **software check**, not a cryptographic second factor. Someone with the private bundle and password can extract the signing key outside the CLI. A replay of the enrollment image can pass. The experimental Hamming distance cutoff of 0.32 has not been calibrated for your sensor. There is no liveness check, and the signature does not attest that iris matching took place.

## How file hiding works

1. Compresses the input file and encrypts it with AES-256-GCM using a key derived from the password with scrypt.
2. Embeds the salt, encrypted header, and ciphertext at positions that can be reproduced using the password.
3. Adds a small amount of padding with equal numbers of 0 and 1 bits when space is available.

Supports non-animated 8-bit RGB and RGBA PNGs and preserves alpha values. Resizing or converting to JPEG can change pixel values and prevent recovery. Statistical analysis may still detect embedded data.

The CLI can restore v1 and v2 PNGs created by earlier Python and Node.js versions. It saves new images in the v2 format.

# PNG Scatter

A command-line tool that encrypts a file and stores it in the least-significant RGB bits of one or more PNG images. Requires Node.js 22 or later.

## Quick start

```sh
git clone https://github.com/Inchoo-l/png-scatter.git
cd png-scatter
npm ci
node cli.js hide secret.zip photo.png
node cli.js restore restored.zip photo.png
```

`hide` asks for the password twice and saves the images in `encoded/`. If an output name already exists, it adds a number, such as `photo (2).png`. To restore the file, pass the image name printed by `hide` and enter the same password. Put filenames containing spaces in quotes.

`secret.zip` is the file to hide; `photo.png` is the image that carries it. Use paths to your own files. When you give `hide` only a filename, it looks in the current directory first, then in your `Downloads` folder.

### Split a file across multiple images

If you used multiple images, pass every PNG created during that run.

```sh
node cli.js hide secret.zip photo1.png photo2.png -o output
node cli.js restore restored.zip output/photo1.png output/photo2.png
```

If the folder contains only PNGs from that run, you can also use `node cli.js decode output -o restored.zip`.

## How it works

1. Compresses the input file and encrypts it with AES-256-GCM using a key derived from the password with scrypt.
2. Embeds the salt, encrypted header, and ciphertext at positions that can be reproduced using the password.
3. Adds a small amount of padding with equal numbers of 0 and 1 bits when space is available.

Supports non-animated 8-bit RGB and RGBA PNGs up to 100 million pixels and preserves alpha values. Resizing or converting to JPEG can change pixel values and prevent recovery. Statistical analysis may still detect embedded data.

The CLI can restore v1 and v2 PNGs created by the original `png_scatter.py`. It saves new images in the v2 format.

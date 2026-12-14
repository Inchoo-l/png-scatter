# PNG Scatter

ファイルを暗号化して、1枚または複数枚のPNGのRGB下位ビットに分散して埋め込むCLIです。Node.js 22以降で動作します。

## 使い方

```sh
npm ci
node cli.js hide secret.zip photo.png
node cli.js restore restored.zip photo.png
```

`hide` はパスワードを2回確認し、`encoded/` に画像を保存します。同名の出力があるときは `photo (2).png` のように連番を付けます。`restore` には `hide` が表示した画像名を指定し、同じパスワードを入力します。ファイル名に空白がある場合は引用符で囲んでください。

複数画像に分散した場合は、同じ回に出力した画像をすべて渡します。

```sh
node cli.js hide secret.zip photo1.png photo2.png -o output
node cli.js restore restored.zip output/photo1.png output/photo2.png
```

フォルダ内に同じ回の画像だけがある場合は `node cli.js decode output -o restored.zip` でも復元できます。

## 仕組み

1. 元ファイルを圧縮し、scryptでパスワードから導出した鍵でAES-256-GCM暗号化。
2. パスワードから再現できる位置に、ソルトと暗号化したヘッダー、暗号文を埋め込み。
3. 空き容量がある場合は、0と1が同数の補助ノイズを少量追加。

対応画像は静止画の8-bit RGB/RGBA PNG（1億画素以下）です。透明度の値は保持します。リサイズやJPEG変換などで画素値が変わると復元できなくなります。隠しデータの存在を統計検査で見つけられないことを保証するものではありません。

従来の `png_scatter.py` が作ったv1とv2のPNGを復元でき、新規出力はv2です。

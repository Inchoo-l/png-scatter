import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  ArrowDownToLine,
  ArrowUpRight,
  BadgeCheck,
  Check,
  FileKey2,
  FileSignature,
  ImagePlus,
  KeyRound,
  LockKeyhole,
  PackageOpen,
  ShieldCheck,
  X,
} from 'lucide-react'
import sample from '../examples/encoded.png'
import sampleKey from '../examples/demo.public.pem?raw'
import sampleSignature from '../examples/encoded.png.sig.json?raw'
import { generate, sign, verify } from './signature'
import './style.css'

const repo = 'https://github.com/Inchoo-l/png-scatter'
const tools = [
  {
    name: '署名を検証',
    title: '画像と署名を照合する',
    icon: BadgeCheck,
    action: '署名を検証する',
    note: '作者の公式サイトなど、信頼できる場所から入手した公開鍵を使ってください。',
  },
  {
    name: '署名を作成',
    title: '画像に署名する',
    icon: FileSignature,
    action: '署名を作成する',
    note: '画像は変更せず、作者名と画像のハッシュに署名したJSONファイルを作成します。',
  },
  {
    name: '埋め込む',
    title: 'ファイルを画像に隠す',
    icon: LockKeyhole,
    action: '暗号化して埋め込む',
    note: 'ファイルを暗号化し、1枚のRGB / RGBA PNGに埋め込みます。',
  },
  {
    name: '復元する',
    title: '画像から取り出す',
    icon: PackageOpen,
    action: 'ファイルを復元する',
    note: '1枚のPNGから復元します。保存後に拡張子を元の形式に変更してください。',
  },
]
const fileTypes = {
  image: ['画像', 'image/*'],
  signature: ['署名ファイル', '.json,.sig'],
  publicKey: ['公開鍵', '.pem'],
  privateKey: ['秘密鍵（暗号化PEM）', '.pem'],
  payload: ['隠すファイル', ''],
}
type Slot = keyof typeof fileTypes
type Files = Partial<Record<Slot, File>>
type Proof = { author: string; fingerprint: string }
const slots: Slot[][] = [
  ['image', 'signature', 'publicKey'],
  ['image', 'privateKey'],
  ['image', 'payload'],
  ['image'],
]

function Download({ file }: { file: File }) {
  const [url, setUrl] = useState('')
  useEffect(() => {
    const objectUrl = URL.createObjectURL(file)
    setUrl(objectUrl)
    return () => URL.revokeObjectURL(objectUrl)
  }, [file])
  return (
    <a className="download" href={url} download={file.name}>
      <ArrowDownToLine size={17} />
      {file.name}
    </a>
  )
}

function Workspace({ mode }: { mode: number }) {
  const tool = tools[mode]
  const [files, setFiles] = useState<Files>({})
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [author, setAuthor] = useState('')
  const [keygen, setKeygen] = useState(false)
  const [proof, setProof] = useState<Proof>()
  const [downloads, setDownloads] = useState<File[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const worker = useRef<Worker | null>(null)
  useEffect(() => () => worker.current?.terminate(), [])
  function clear() {
    setError('')
    setProof(undefined)
    setDownloads([])
  }
  function select(slot: Slot, file?: File) {
    if (busy) return
    clear()
    setFiles((prev) => ({ ...prev, [slot]: file }))
  }
  async function run(demo = false) {
    clear()
    setBusy(true)
    try {
      if (!crypto.subtle) throw new Error('HTTPSで開いてください。')
      let input = files
      if (demo) {
        const response = await fetch(sample)
        if (!response.ok) throw new Error('サンプルを読み込めませんでした。')
        input = {
          image: new File([await response.blob()], 'encoded.png'),
          signature: new File([sampleSignature], 'encoded.png.sig.json'),
          publicKey: new File([sampleKey], 'demo.public.pem'),
        }
        setFiles(input)
      }
      if (!keygen)
        for (const slot of slots[mode]) {
          const f = input[slot]
          if (!f) throw new Error(`${fileTypes[slot][0]}を選んでください。`)
          const meta = slot !== 'image' && slot !== 'payload'
          if (f.size > (meta ? 65536 : 67108864))
            throw new Error(`ファイルが大きすぎます（上限 ${meta ? '64 KiB' : '64 MiB'}）。`)
        }
      if (mode && !password) throw new Error('パスワードを入力してください。')
      if ((keygen || mode === 2) && confirmation !== password) throw new Error('パスワードが一致しません。')
      if (keygen) setDownloads(await generate(password))
      else if (mode === 0) setProof(await verify(input.image!, input.signature!, input.publicKey!))
      else if (mode === 1) {
        if (!author.trim()) throw new Error('作者名を入力してください。')
        setDownloads([await sign(input.image!, input.privateKey!, password, author.trim())])
      } else {
        const task = new Worker(new URL('./scatter.worker.ts', import.meta.url), { type: 'module' })
        worker.current = task
        const result = await new Promise<File>((resolve, reject) => {
          task.onmessage = ({ data }) => (data.error ? reject(new Error(data.error)) : resolve(data.file))
          task.onerror = () => reject(new Error('処理に失敗しました。画像の形式とサイズを確認してください。'))
          task.postMessage({ image: input.image, payload: input.payload, password })
        })
        setDownloads([result])
      }
      setPassword('')
      setConfirmation('')
    } catch (e) {
      setError(
        e instanceof SyntaxError
          ? '署名ファイルを読み込めませんでした。'
          : e instanceof DOMException
            ? '鍵の形式、またはブラウザのEd25519対応状況を確認してください。'
            : e instanceof Error
              ? e.message
              : '処理に失敗しました。',
      )
    } finally {
      worker.current?.terminate()
      worker.current = null
      setBusy(false)
    }
  }
  return (
    <section className="workspace">
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void run()
        }}
      >
        <h2>{keygen ? '署名用の鍵を作る' : tool.title}</h2>
        <p>{keygen ? '秘密鍵は自分だけで保管し、公開鍵のみを配布してください。' : tool.note}</p>
        <fieldset disabled={busy}>
          {mode === 1 && (
            <button
              type="button"
              className="link"
              onClick={() => {
                clear()
                setKeygen(!keygen)
                setPassword('')
                setConfirmation('')
              }}
            >
              <KeyRound size={16} />
              {keygen ? '署名画面に戻る' : '鍵をお持ちでない方：鍵を作成'}
            </button>
          )}
          {!keygen &&
            slots[mode].map((slot) => {
              const file = files[slot]
              const Icon = slot === 'image' ? ImagePlus : slot === 'signature' ? FileSignature : FileKey2
              return (
                <div className="file" key={slot}>
                  <label
                    onDragOver={(e) => e.preventDefault()}
                    onDrop={(e) => {
                      e.preventDefault()
                      select(slot, e.dataTransfer.files[0])
                    }}
                  >
                    <Icon size={21} />
                    <span>
                      {fileTypes[slot][0]}
                      <small>
                        {file?.name ||
                          (slot === 'image' && mode >= 2 ? 'PNG' : fileTypes[slot][1] || '任意の形式')}
                      </small>
                    </span>
                    {!file && <strong>選択</strong>}
                    <input
                      type="file"
                      aria-label={fileTypes[slot][0]}
                      accept={slot === 'image' && mode >= 2 ? '.png' : fileTypes[slot][1]}
                      onChange={(e) => {
                        if (e.target.files?.length) select(slot, e.target.files[0])
                        e.target.value = ''
                      }}
                    />
                  </label>
                  {file && (
                    <button type="button" aria-label="選択を解除" onClick={() => select(slot)}>
                      <X size={17} />
                    </button>
                  )}
                </div>
              )
            })}
          {mode === 1 && !keygen && (
            <input
              aria-label="作者名"
              placeholder="作者名"
              value={author}
              maxLength={200}
              onChange={(e) => {
                clear()
                setAuthor(e.target.value)
              }}
            />
          )}
          {mode !== 0 && (
            <input
              type="password"
              aria-label="パスワード"
              placeholder="パスワード"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          )}
          {(keygen || mode === 2) && (
            <input
              type="password"
              aria-label="パスワード（確認）"
              placeholder="パスワード（確認）"
              value={confirmation}
              onChange={(e) => setConfirmation(e.target.value)}
            />
          )}
          <button className="primary" type="submit">
            <tool.icon size={20} />
            {busy ? '処理中…' : keygen ? '鍵ペアを作成' : tool.action}
          </button>
        </fieldset>
        <div aria-live="polite">
          {error && <div className="error">{error}</div>}
          {proof && (
            <div className="proof">
              <b>
                <Check size={18} />
                公開鍵の署名と画像が一致しました
              </b>
              署名に記載された作者名：<bdi>{proof.author}</bdi>
              <small>公開鍵の指紋（SHA-256）</small>
              <code>{proof.fingerprint}</code>
            </div>
          )}
          {downloads.map((file) => (
            <Download key={file.name} file={file} />
          ))}
        </div>
      </form>
      <aside>
        <div className="preview">
          <img src={sample} alt="星空と山の下にテントがある署名付きのサンプル画像" />
        </div>
        {mode === 0 ? (
          <>
            <h3>サンプルで試す</h3>
            <p>この画像と付属の署名・公開鍵を使って、検証結果を確認できます。</p>
            <button className="secondary" disabled={busy} onClick={() => run(true)}>
              サンプルを検証 <ArrowUpRight size={18} />
            </button>
            <p className="fine">署名の一致は、作品の原作者や著作権者であることまでは証明しません。</p>
          </>
        ) : (
          <>
            <h3>{mode === 1 ? '公開する最終版に署名' : 'PNGをそのまま保存'}</h3>
            <p>
              {mode === 1
                ? '署名後に画像を変更すると一致しなくなります。虹彩照合付きの鍵はCLI版をご利用ください。'
                : 'リサイズやJPEG変換でデータが壊れる場合があります。複数画像の処理にはCLI版をご利用ください。'}
            </p>
            <a className="link" href={repo}>
              CLIの使い方 <ArrowUpRight size={16} />
            </a>
          </>
        )}
      </aside>
    </section>
  )
}

function App() {
  const [mode, setMode] = useState(0)
  return (
    <>
      <header>
        <div className="brand">
          <i />
          PNG Scatter
        </div>
        <a href={repo}>
          GitHub <ArrowUpRight size={17} />
        </a>
      </header>
      <main>
        <div className="intro">
          <h1>
            画像の署名と、
            <br className="mobile" />
            データの保護。
          </h1>
          <span>
            <ShieldCheck size={17} />
            ファイルは端末内で処理します
          </span>
        </div>
        <nav>
          {tools.map(({ name, icon: Icon }, i) => (
            <button key={name} aria-pressed={mode === i} onClick={() => setMode(i)}>
              <Icon size={19} />
              {name}
            </button>
          ))}
        </nav>
        <Workspace mode={mode} key={mode} />
      </main>
    </>
  )
}
createRoot(document.getElementById('root')!).render(<App />)

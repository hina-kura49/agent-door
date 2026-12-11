# AgentDoor の設定（Claude Code への指示）

> **読んでいるあなたへ:** このファイルを Claude Code の画面にドラッグして（または中身を貼って）、「これをやって」と言うだけです。
>
> **Claude Code へ:** この人は、AI の通信を見張る Mac のアプリ AgentDoor を、ターミナルで使う Claude Code につなぎたいと思っています。次の手順で進めてください。この人のものは消さない・上書きしないこと。ここに書いていない変更は、する前に必ず聞くこと。`~/.zshrc` などの設定ファイルを自分で書きかえないこと（書きかえは AgentDoor のコマンドがします）。最後に、何をしたかを報告すること。この人は開発者ではないかもしれないので、やさしい言葉で話してください。

以下、`AD` は `/Applications/AgentDoor.app/Contents/Resources/agent-door` のことです。

## 1. AgentDoor が入っているか確かめる

```sh
test -x /Applications/AgentDoor.app/Contents/Resources/agent-door && echo installed || echo missing
```

- `missing` と出たら、ここで止めます。「先に https://github.com/hina-kura49/agent-door/releases/latest から AgentDoor-…-macOS.dmg をダウンロードし、AgentDoor をアプリケーションに入れて一度開いてから、もう一度このファイルを渡してください」と伝えます。

## 2. 今の状態を見る

`AD doctor` を実行します。JSON が出ます。

- `connected: true` なら、もうつながっています。手順 4 へ進みます。
- `other: true` なら、この人の設定ファイルに `claude` の定義（alias か関数）がすでにあります。手順 3 の表のとおりにします。
- `shell_supported: false` なら、この人のターミナルの種類（fish など）は自動ではつなげません。止めて、「この種類のターミナルには自動ではつなげません。`agent-door run --ask -- claude` で始めると見張られます」と伝えます。
- `watching` が `null` なら、「メニューバーの AgentDoor を開いておいてください（開いていなくても、つないだ後の claude は見張られます）」と伝えます。

## 3. つなぐ

`AD connect` を実行します。書く前に設定ファイルの控えを同じ場所に取り、印で挟んだブロックを末尾に足すだけで、ほかの行には触りません。

| 出力 | すること |
| --- | --- |
| `{"ok":true,"result":"connected",…}` | 済みました。`backup` の場所を覚えておき、手順 4 へ。 |
| `{"ok":true,"result":"already",…}` | もともとつながっていました。手順 4 へ。 |
| `{"ok":false,"error":"other",…}` | この人が自分で `claude` の決まりを作っています。何も変えていません。「あなたの設定に、Claude Code の起動の決まりがすでにあります。そのままにしました」と伝え、その行を見せて、どうしたいかを聞きます。この人の行は書きかえないでください。 |
| `{"ok":false,"error":"shell"}` | 手順 2 の `shell_supported: false` と同じように伝えます。 |
| それ以外 | 止めて、出た内容をそのまま伝えます。手でファイルを書きかえないでください。 |

## 4. 確かめる

1. もう一度 `AD doctor` を実行し、`connected` が `true` なら成功です。
2. `claude_signed_in` が `false` なら、「Claude Code にまだログインしていません。ターミナルで `claude` と打ち、ブラウザでログインしてください」と伝えます。
3. 「開いているターミナルの窓を一度閉じて開き直し、`claude` と打つと、AgentDoor が見張ります。危ないことがあると、止めるかどうかを聞く窓が出ます」と伝えます。

鍵の信頼（`AD ca --trust`）は、Mac のパスワードが要り、Claude Code の見張りには要らないので、この人に頼まれない限りしないでください。

## 5. 報告する

最後に、この人の言葉で短く報告します。

- 何を変えたか（変える必要がなかったなら、そのこと）
- 控えの場所（`connect` の出力の `backup`。例 `~/.zshrc.agent-door-20261211-101500.bak`）
- 元に戻し方: メニューバーの AgentDoor の「使い方ガイド…」で「自動でつなぐ」のページを開き「元に戻す」を押すか、Claude Code に `/Applications/AgentDoor.app/Contents/Resources/agent-door disconnect` を実行してもらう（足したブロックだけが消えます）

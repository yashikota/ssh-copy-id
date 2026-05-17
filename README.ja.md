# ssh-copy-id

`ssh-copy-id` は、Windows でも使いやすい Go 製の OpenSSH `ssh-copy-id` 互換 CLI です  

## 必要なもの

- `ssh`
- `ssh-add`
- `sftp` (`-s` 使用時)

## インストール

```powershell
go install github.com/yashikota/ssh-copy-id@latest
```

もしくは [GitHub Releases](https://github.com/yashikota/ssh-copy-id/releases) から実行ファイルをダウンロード  

## 使い方

```text
ssh-copy-id [-h|-?|-f|-n|-s|-x] [-i [identity_file]] [-t target_path] [-F ssh_config] [[-o <ssh -o options>] ...] [-p port] [user@]hostname
```

## 主なオプション

- `-i [identity_file]`: コピーする公開鍵を指定します。`.pub` がない場合は自動で補完します。省略時は既定の公開鍵を使います。
- `-f`: リモートに同じ鍵が存在するか確認せず、強制的に追加します。
- `-n`: dry-run です。実際には追加せず、追加予定の鍵だけを表示します。
- `-s`: remote shell ではなく `sftp` を使って `authorized_keys` を更新します。
- `-t target_path`: リモート側で鍵を追加するファイルパスを指定します。既定は `.ssh/authorized_keys` です。
- `-p port`: SSH 接続先ポートを指定します。
- `-o ssh_option`: `ssh` に渡すオプションを指定します。複数回指定できます。
- `-F ssh_config`: 使用する SSH 設定ファイルを指定します。
- `-x`: デバッグ用に実行コマンドを表示します。

## 例

```powershell
ssh-copy-id user@example.com
ssh-copy-id -i $HOME\.ssh\id_ed25519.pub user@example.com
ssh-copy-id -p 2222 -o StrictHostKeyChecking=accept-new user@example.com
ssh-copy-id -n -i user@example.com
```

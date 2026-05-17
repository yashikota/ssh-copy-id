# ssh-copy-id

`ssh-copy-id` is a Windows-friendly Go implementation compatible with OpenSSH `ssh-copy-id`.

[日本語 README](README.ja.md)

## Requirements

- `ssh`
- `ssh-add`
- `sftp` when using `-s`

## Installation

```powershell
go install github.com/yashikota/ssh-copy-id@latest
```

Or download a binary from [GitHub Releases](https://github.com/yashikota/ssh-copy-id/releases).

## Usage

```text
ssh-copy-id [-h|-?|-f|-n|-s|-x] [-i [identity_file]] [-t target_path] [-F ssh_config] [[-o <ssh -o options>] ...] [-p port] [user@]hostname
```

## Main Options

- `-i [identity_file]`: Specify the public key to copy. If `.pub` is omitted, it is added automatically. If no file is specified, the default public key is used.
- `-f`: Force adding keys without checking whether the same keys already exist on the remote host.
- `-n`: Dry run. Show the keys that would be added without modifying the remote host.
- `-s`: Use `sftp` instead of a remote shell to update `authorized_keys`.
- `-t target_path`: Specify the remote file path to add keys to. The default is `.ssh/authorized_keys`.
- `-p port`: Specify the SSH port.
- `-o ssh_option`: Pass an option to `ssh`. This can be specified multiple times.
- `-F ssh_config`: Specify the SSH config file to use.
- `-x`: Print executed commands for debugging.

## Examples

```powershell
ssh-copy-id user@example.com
ssh-copy-id -i $HOME\.ssh\id_ed25519.pub user@example.com
ssh-copy-id -p 2222 -o StrictHostKeyChecking=accept-new user@example.com
ssh-copy-id -n -i user@example.com
```

"""Drive the two interactive phases of install.sh --recover in the disposable guest."""
from pathlib import Path
import sys

import pexpect


def main():
    if Path('/etc/hostname').read_text().strip() != 'paired-destination':
        raise SystemExit('Expected the clean destination VM')
    first = sys.argv[1] == 'base'
    script = '/root/project/install.sh' if first else '/var/lib/az-hub/recovery/project/install.sh'
    args = [script, '--recover'] + (['--keep-links'] if first else [])
    proc = pexpect.spawn('bash', args, encoding='utf-8', codec_errors='replace', timeout=1800)
    proc.setwinsize(45, 180)
    # Installer output can contain generated credentials. Keep the transcript inside the VM.
    def answer(prompt, value):
        proc.expect(prompt)
        proc.sendline(value)

    with Path('/root/wizard-' + sys.argv[1] + '.log').open('w') as log:
        proc.logfile_read = log
        answer("Пароль AZ-Hub", "local-fixture-150")
        if first:
            answer('Enter для продолжения без других замен', '')
            answer(r'архивы доверенные.*?\[да/Н\]', 'да')
            if proc.expect(["Проверка чистого VPS", "Это чистый VPS. Установить AntiZapret"]) == 0:
                proc.sendline("1")
            else:
                proc.sendline("\x15д")
            for value in Path('/root/base-answers').read_text().splitlines():
                answer(r'(?i)\[(?:[0-9]+-[0-9]+|y/n)\]: |press Enter to skip: |Custom Cloudflare WARP endpoint \(ip:port\): ', '\x15' + value)
        else:
            answer(r'После перезагрузки SSH и AntiZapret работают.*?\[да/Н\]', 'да')
            answer(r'Вернуть клиентов, ключи и права по этому плану.*?\[да/Н\]', 'да')
            if proc.expect(['Скачать базы сразу после переноса', 'Настроить Telegram-бота сейчас']) == 0:
                proc.sendline('н')
                proc.expect('Настроить Telegram-бота сейчас')
            proc.sendline('н')
        proc.expect(pexpect.EOF)
        proc.close()
        if proc.exitstatus != 0:
            raise SystemExit('Recovery wizard failed during ' + sys.argv[1])


if __name__ == '__main__':
    main()
